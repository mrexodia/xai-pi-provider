/**
 * xAI Grok OAuth Provider Extension for Pi
 *
 * Registers an xai-oauth provider backed by xAI's OpenAI-compatible API.
 * Authentication uses /login xai-oauth for xAI OAuth/SuperGrok subscription access.
 */

import { getModels, type OAuthCredentials, type OAuthLoginCallbacks } from "@earendil-works/pi-ai";
import type { ExtensionAPI, ProviderModelConfig } from "@earendil-works/pi-coding-agent";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";

// =============================================================================
// Constants
// =============================================================================

const PROVIDER_ID = "xai-oauth";
const XAI_API_BASE = (process.env.HERMES_XAI_BASE_URL || process.env.XAI_BASE_URL || "https://api.x.ai/v1").replace(
	/\/+$/,
	"",
);

const XAI_OAUTH_ISSUER = process.env.XAI_OAUTH_ISSUER || "https://auth.x.ai";
const XAI_OAUTH_DISCOVERY_URL = `${XAI_OAUTH_ISSUER}/.well-known/openid-configuration`;
const XAI_OAUTH_CLIENT_ID = process.env.XAI_OAUTH_CLIENT_ID || "b1a00492-073a-47ea-816f-4c329264a828";
const XAI_OAUTH_SCOPE =
	process.env.XAI_OAUTH_SCOPE || "openid profile email offline_access grok-cli:access api:access";
const XAI_OAUTH_REDIRECT_HOST = process.env.XAI_OAUTH_REDIRECT_HOST || "127.0.0.1";
const XAI_OAUTH_REDIRECT_PORT = Number.parseInt(process.env.XAI_OAUTH_REDIRECT_PORT || "56121", 10);
const XAI_OAUTH_REDIRECT_PATH = process.env.XAI_OAUTH_REDIRECT_PATH || "/callback";
const XAI_OAUTH_TIMEOUT_MS = Number.parseInt(process.env.XAI_OAUTH_TIMEOUT_MS || "300000", 10);
const XAI_FETCH_TIMEOUT_MS = Number.parseInt(process.env.XAI_FETCH_TIMEOUT_MS || "20000", 10);
const TOKEN_REFRESH_SKEW_MS = 120_000;

// =============================================================================
// Models
// =============================================================================

const XAI_MODELS: ProviderModelConfig[] = getModels("xai").map((model) => ({
	id: model.id,
	name: model.name,
	reasoning: model.reasoning,
	thinkingLevelMap: model.thinkingLevelMap,
	input: [...model.input],
	cost: { ...model.cost },
	contextWindow: model.contextWindow,
	maxTokens: model.maxTokens,
	compat: model.compat,
}));

// =============================================================================
// Generic helpers
// =============================================================================

function base64Url(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function generatePKCE(): Promise<{ verifier: string; challenge: string }> {
	const verifierBytes = new Uint8Array(64);
	crypto.getRandomValues(verifierBytes);
	const verifier = base64Url(verifierBytes).slice(0, 128);
	const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
	return { verifier, challenge: base64Url(new Uint8Array(hash)) };
}

function createNonce(): string {
	return crypto.randomUUID().replace(/-/g, "");
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
	const parts = token.split(".");
	if (parts.length !== 3) return null;
	try {
		const payload = parts[1]!.replace(/-/g, "+").replace(/_/g, "/");
		const padded = payload + "=".repeat((4 - (payload.length % 4)) % 4);
		return JSON.parse(atob(padded)) as Record<string, unknown>;
	} catch {
		return null;
	}
}

function tokenExpiresAtMs(payload: TokenPayload, accessToken: string): number {
	const now = Date.now();
	let expires = now + 60 * 60 * 1000;

	if (typeof payload.expires_in === "number" && Number.isFinite(payload.expires_in) && payload.expires_in > 0) {
		expires = now + payload.expires_in * 1000;
	} else {
		const claims = decodeJwtPayload(accessToken);
		const exp = claims?.exp;
		if (typeof exp === "number" && Number.isFinite(exp)) {
			expires = exp * 1000;
		}
	}

	return Math.max(now + 30_000, expires - TOKEN_REFRESH_SKEW_MS);
}

function withTimeoutSignal(parent: AbortSignal | undefined, timeoutMs: number): { signal: AbortSignal; cleanup: () => void } {
	const controller = new AbortController();
	const timeout = setTimeout(() => controller.abort(new Error("Request timed out")), timeoutMs);
	const onAbort = () => controller.abort(parent?.reason);
	parent?.addEventListener("abort", onAbort, { once: true });
	return {
		signal: controller.signal,
		cleanup: () => {
			clearTimeout(timeout);
			parent?.removeEventListener("abort", onAbort);
		},
	};
}

async function fetchJson<T>(url: string, init: RequestInit = {}, signal?: AbortSignal): Promise<T> {
	const timeout = withTimeoutSignal(signal, XAI_FETCH_TIMEOUT_MS);
	try {
		const response = await fetch(url, { ...init, signal: timeout.signal });
		if (!response.ok) {
			const body = await response.text().catch(() => "");
			throw new Error(`${response.status} ${response.statusText}${body ? `: ${body}` : ""}`);
		}
		return (await response.json()) as T;
	} finally {
		timeout.cleanup();
	}
}

// =============================================================================
// xAI OIDC discovery
// =============================================================================

interface XaiDiscovery {
	authorization_endpoint: string;
	token_endpoint: string;
}

function validateXaiEndpoint(raw: string, field: string): string {
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		throw new Error(`xAI discovery returned an invalid ${field}: ${raw}`);
	}

	if (url.protocol !== "https:") {
		throw new Error(`xAI discovery returned a non-HTTPS ${field}: ${raw}`);
	}

	const host = url.hostname.toLowerCase();
	if (host !== "x.ai" && !host.endsWith(".x.ai")) {
		throw new Error(`xAI discovery ${field} host is not on x.ai: ${host}`);
	}

	return raw;
}

async function discoverXai(signal?: AbortSignal): Promise<XaiDiscovery> {
	const payload = await fetchJson<Partial<XaiDiscovery>>(
		XAI_OAUTH_DISCOVERY_URL,
		{ headers: { Accept: "application/json" } },
		signal,
	);

	const authorizationEndpoint = String(payload.authorization_endpoint || "").trim();
	const tokenEndpoint = String(payload.token_endpoint || "").trim();
	if (!authorizationEndpoint || !tokenEndpoint) {
		throw new Error("xAI OIDC discovery response is missing required endpoints");
	}

	return {
		authorization_endpoint: validateXaiEndpoint(authorizationEndpoint, "authorization_endpoint"),
		token_endpoint: validateXaiEndpoint(tokenEndpoint, "token_endpoint"),
	};
}

// =============================================================================
// Loopback callback server
// =============================================================================

interface CallbackResult {
	code?: string;
	error?: string;
	errorDescription?: string;
}

interface CallbackServer {
	redirectUri: string;
	waitForCallback: () => Promise<CallbackResult | null>;
	cancelWait: () => void;
	close: () => void;
}

function sendHtml(res: ServerResponse, status: number, title: string, body: string): void {
	res.statusCode = status;
	res.setHeader("Content-Type", "text/html; charset=utf-8");
	res.end(`<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head><body><h1>${title}</h1><p>${body}</p></body></html>`);
}

function maybeWriteCors(req: IncomingMessage, res: ServerResponse): void {
	const origin = req.headers.origin;
	if (origin === "https://accounts.x.ai" || origin === "https://auth.x.ai") {
		res.setHeader("Access-Control-Allow-Origin", origin);
		res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
		res.setHeader("Access-Control-Allow-Headers", "Content-Type");
		res.setHeader("Access-Control-Allow-Private-Network", "true");
		res.setHeader("Vary", "Origin");
	}
}

function createCallbackHandler(
	expectedPath: string,
	expectedState: string,
	settle: (result: CallbackResult | null) => void,
): (req: IncomingMessage, res: ServerResponse) => void {
	return (req, res) => {
		maybeWriteCors(req, res);

		if (req.method === "OPTIONS") {
			res.statusCode = 204;
			res.end();
			return;
		}

		if (req.method !== "GET") {
			sendHtml(res, 405, "Method not allowed", "Only GET is supported for this OAuth callback.");
			return;
		}

		const url = new URL(req.url || "/", `http://${XAI_OAUTH_REDIRECT_HOST}`);
		if (url.pathname !== expectedPath) {
			sendHtml(res, 404, "Not found", "OAuth callback route not found.");
			return;
		}

		const state = url.searchParams.get("state") || "";
		if (state !== expectedState) {
			sendHtml(res, 400, "xAI authorization failed", "State mismatch. Return to Pi and try again.");
			return;
		}

		const error = url.searchParams.get("error") || "";
		if (error) {
			const errorDescription = url.searchParams.get("error_description") || error;
			settle({ error, errorDescription });
			sendHtml(res, 400, "xAI authorization failed", "Return to Pi for details.");
			return;
		}

		const code = url.searchParams.get("code") || "";
		if (!code) {
			settle({ error: "missing_code", errorDescription: "Missing authorization code" });
			sendHtml(res, 400, "xAI authorization failed", "The callback did not include an authorization code.");
			return;
		}

		settle({ code });
		sendHtml(res, 200, "xAI authorization received", "You can close this tab and return to Pi.");
	};
}

async function startCallbackServer(state: string): Promise<CallbackServer> {
	const host = XAI_OAUTH_REDIRECT_HOST;
	const ports = Number.isFinite(XAI_OAUTH_REDIRECT_PORT) && XAI_OAUTH_REDIRECT_PORT > 0 ? [XAI_OAUTH_REDIRECT_PORT, 0] : [0];
	let lastError: unknown;

	for (const port of ports) {
		const result = await tryStartCallbackServer(host, port, state).catch((error) => {
			lastError = error;
			return null;
		});
		if (result) return result;
	}

	throw new Error(`Could not bind xAI OAuth callback server: ${lastError instanceof Error ? lastError.message : lastError}`);
}

function tryStartCallbackServer(host: string, port: number, state: string): Promise<CallbackServer> {
	return new Promise((resolve, reject) => {
		let settled = false;
		let settleWait: ((result: CallbackResult | null) => void) | undefined;
		const waitPromise = new Promise<CallbackResult | null>((waitResolve) => {
			settleWait = (result) => {
				if (settled) return;
				settled = true;
				waitResolve(result);
			};
		});

		let server: Server;
		server = createServer(createCallbackHandler(XAI_OAUTH_REDIRECT_PATH, state, (result) => settleWait?.(result)));
		server.once("error", reject);
		server.listen(port, host, () => {
			server.off("error", reject);
			const address = server.address();
			const actualPort = typeof address === "object" && address ? address.port : port;
			resolve({
				redirectUri: `http://${host}:${actualPort}${XAI_OAUTH_REDIRECT_PATH}`,
				waitForCallback: () => waitPromise,
				cancelWait: () => settleWait?.(null),
				close: () => {
					try {
						server.close();
					} catch {
						// ignore close errors
					}
				},
			});
		});
	});
}

function parseAuthorizationInput(input: string, expectedState: string): CallbackResult {
	const value = input.trim();
	if (!value) return { error: "missing_code", errorDescription: "No authorization code entered" };

	try {
		const url = new URL(value);
		const state = url.searchParams.get("state");
		if (state && state !== expectedState) return { error: "state_mismatch", errorDescription: "State mismatch" };
		const error = url.searchParams.get("error");
		if (error) return { error, errorDescription: url.searchParams.get("error_description") || error };
		return { code: url.searchParams.get("code") || undefined };
	} catch {
		// not a URL
	}

	if (value.includes("code=")) {
		const params = new URLSearchParams(value);
		const state = params.get("state");
		if (state && state !== expectedState) return { error: "state_mismatch", errorDescription: "State mismatch" };
		const error = params.get("error");
		if (error) return { error, errorDescription: params.get("error_description") || error };
		return { code: params.get("code") || undefined };
	}

	return { code: value };
}

async function waitForAuthorizationCode(
	callbacks: OAuthLoginCallbacks,
	server: CallbackServer,
	state: string,
): Promise<string> {
	let manualInput: string | undefined;
	let manualError: Error | undefined;
	let timeout: ReturnType<typeof setTimeout> | undefined;

	const abortOrTimeout = new Promise<null>((resolve) => {
		timeout = setTimeout(() => resolve(null), XAI_OAUTH_TIMEOUT_MS);
		callbacks.signal?.addEventListener("abort", () => resolve(null), { once: true });
	});

	const manualPromise = callbacks.onManualCodeInput
		? callbacks
				.onManualCodeInput()
				.then((input) => {
					manualInput = input;
					server.cancelWait();
				})
				.catch((error) => {
					manualError = error instanceof Error ? error : new Error(String(error));
					server.cancelWait();
				})
		: undefined;

	try {
		const callback = await Promise.race([server.waitForCallback(), abortOrTimeout]);
		if (manualError) throw manualError;

		if (callback?.error) throw new Error(callback.errorDescription || callback.error);
		if (callback?.code) return callback.code;

		if (manualPromise) {
			await manualPromise;
			if (manualError) throw manualError;
			if (manualInput) {
				const parsed = parseAuthorizationInput(manualInput, state);
				if (parsed.error) throw new Error(parsed.errorDescription || parsed.error);
				if (parsed.code) return parsed.code;
			}
		}

		if (callbacks.signal?.aborted) throw new Error("Login cancelled");

		const input = await callbacks.onPrompt({
			message: "Paste the xAI authorization code or full redirect URL:",
			allowEmpty: false,
		});
		const parsed = parseAuthorizationInput(input, state);
		if (parsed.error) throw new Error(parsed.errorDescription || parsed.error);
		if (parsed.code) return parsed.code;

		throw new Error("Missing authorization code");
	} finally {
		if (timeout) clearTimeout(timeout);
	}
}

// =============================================================================
// OAuth token exchange / refresh
// =============================================================================

interface TokenPayload {
	access_token?: string;
	refresh_token?: string;
	id_token?: string;
	expires_in?: number;
	token_type?: string;
	[key: string]: unknown;
}

async function exchangeAuthorizationCode(
	code: string,
	codeVerifier: string,
	redirectUri: string,
	tokenEndpoint: string,
	signal?: AbortSignal,
): Promise<OAuthCredentials> {
	const payload = await fetchJson<TokenPayload>(
		tokenEndpoint,
		{
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
			body: new URLSearchParams({
				grant_type: "authorization_code",
				code,
				redirect_uri: redirectUri,
				client_id: XAI_OAUTH_CLIENT_ID,
				code_verifier: codeVerifier,
			}).toString(),
		},
		signal,
	);

	const accessToken = String(payload.access_token || "").trim();
	const refreshToken = String(payload.refresh_token || "").trim();
	if (!accessToken) throw new Error("xAI token exchange did not return an access token");
	if (!refreshToken) throw new Error("xAI token exchange did not return a refresh token");

	return {
		access: accessToken,
		refresh: refreshToken,
		expires: tokenExpiresAtMs(payload, accessToken),
		idToken: String(payload.id_token || ""),
		tokenType: String(payload.token_type || "Bearer"),
		tokenEndpoint,
		redirectUri,
	};
}

async function refreshXaiToken(credentials: OAuthCredentials): Promise<OAuthCredentials> {
	const tokenEndpoint = validateXaiEndpoint(
		String(credentials.tokenEndpoint || (await discoverXai()).token_endpoint),
		"token_endpoint",
	);

	const payload = await fetchJson<TokenPayload>(tokenEndpoint, {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
		body: new URLSearchParams({
			grant_type: "refresh_token",
			client_id: XAI_OAUTH_CLIENT_ID,
			refresh_token: credentials.refresh,
		}).toString(),
	});

	const accessToken = String(payload.access_token || "").trim();
	if (!accessToken) throw new Error("xAI token refresh did not return an access token");

	return {
		...credentials,
		access: accessToken,
		refresh: String(payload.refresh_token || credentials.refresh).trim(),
		expires: tokenExpiresAtMs(payload, accessToken),
		idToken: String(payload.id_token || credentials.idToken || ""),
		tokenType: String(payload.token_type || credentials.tokenType || "Bearer"),
		tokenEndpoint,
	};
}

// =============================================================================
// OAuth login
// =============================================================================

function buildAuthorizeUrl(args: {
	authorizationEndpoint: string;
	redirectUri: string;
	codeChallenge: string;
	state: string;
	nonce: string;
}): string {
	const params = new URLSearchParams({
		response_type: "code",
		client_id: XAI_OAUTH_CLIENT_ID,
		redirect_uri: args.redirectUri,
		scope: XAI_OAUTH_SCOPE,
		code_challenge: args.codeChallenge,
		code_challenge_method: "S256",
		state: args.state,
		nonce: args.nonce,
		plan: "generic",
		referrer: "pi-xai-provider",
	});
	return `${args.authorizationEndpoint}?${params.toString()}`;
}

async function loginXai(callbacks: OAuthLoginCallbacks): Promise<OAuthCredentials> {
	callbacks.onProgress?.("Discovering xAI OAuth endpoints...");
	const discovery = await discoverXai(callbacks.signal);
	const { verifier, challenge } = await generatePKCE();
	const state = createNonce();
	const nonce = createNonce();

	const server = await startCallbackServer(state);
	try {
		const url = buildAuthorizeUrl({
			authorizationEndpoint: discovery.authorization_endpoint,
			redirectUri: server.redirectUri,
			codeChallenge: challenge,
			state,
			nonce,
		});

		callbacks.onAuth({
			url,
			instructions: `Authorize xAI in your browser. Pi is listening on ${server.redirectUri}.`,
		});
		callbacks.onProgress?.("Waiting for xAI authorization...");

		const code = await waitForAuthorizationCode(callbacks, server, state);
		callbacks.onProgress?.("Exchanging xAI authorization code...");
		return await exchangeAuthorizationCode(code, verifier, server.redirectUri, discovery.token_endpoint, callbacks.signal);
	} finally {
		server.close();
	}
}

// =============================================================================
// Extension entry point
// =============================================================================

export default function (pi: ExtensionAPI) {
	pi.registerProvider(PROVIDER_ID, {
		name: "xAI Grok OAuth",
		baseUrl: XAI_API_BASE,
		api: "openai-completions",
		models: XAI_MODELS,
		oauth: {
			name: "xAI Grok OAuth (SuperGrok Subscription)",
			usesCallbackServer: true,
			login: loginXai,
			refreshToken: refreshXaiToken,
			getApiKey: (credentials) => credentials.access,
		},
	});
}
