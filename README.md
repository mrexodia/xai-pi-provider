# xai-pi-provider

xAI Grok OAuth provider extension for Pi.

This registers a new `xai-oauth` provider using xAI's OpenAI-compatible API. It supports `/login xai-oauth` for xAI OAuth/SuperGrok subscription access.

## Prerequisites

Install [Pi](https://pi.dev):

```bash
npm install -g @earendil-works/pi-coding-agent
```

## Installation

```bash
pi install git:github.com/mrexodia/xai-pi-provider
```

For local testing from this checkout:

```bash
pi -e ./xai.ts
```

## Usage

Start Pi and log in:

```text
/login xai-oauth
```

A browser opens for xAI authorization. After approval, select an `xai-oauth/*` model with `/model` or Ctrl+L.

## Configuration

Environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `XAI_BASE_URL` | `https://api.x.ai/v1` | xAI-compatible API base URL |
| `HERMES_XAI_BASE_URL` | unset | Alternate API base URL override |
| `XAI_OAUTH_REDIRECT_HOST` | `127.0.0.1` | Loopback host for OAuth callback |
| `XAI_OAUTH_REDIRECT_PORT` | `56121` | Preferred loopback callback port |
| `XAI_OAUTH_TIMEOUT_MS` | `300000` | OAuth wait timeout |

If you run Pi over SSH, forward the callback port before logging in:

```bash
ssh -N -L 56121:127.0.0.1:56121 <user>@<host>
```

## Credits

Fully pasted from [hermes-agent](https://github.com/NousResearch/hermes-agent/blob/7fee1f61eb52d1706af04c9606ee1a2e7ef3afc3/hermes_cli/auth.py).
