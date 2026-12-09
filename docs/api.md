# API reference

Base URL: `https://your-host`. All bodies are JSON. All errors are
`application/problem+json` (RFC 9457).

Interactive schema: `GET /api/docs` · machine schema: `GET /api/openapi.json`.

## Authentication

Three mechanisms, checked in this order:

| Mechanism | Header | Lifetime |
| --- | --- | --- |
| Bearer JWT | `Authorization: Bearer <token>` | 12 h (configurable) |
| API key | `X-API-Key: tp_live_…` | until revoked |
| Session cookie | `tp_session` (HttpOnly) | 12 h, CSRF-protected |

Cookie-authenticated **mutations** must also send `X-CSRF-Token` matching the
`tp_csrf` cookie. Bearer tokens and API keys are exempt.

## Auth endpoints

### `POST /api/v1/auth/register`

```json
{ "email": "you@example.com", "password": "at-least-10-chars", "display_name": "Ada" }
```

`201` → `{ access_token, token_type, expires_in, user }`.
`409` duplicate email · `422` weak password · `429` rate-limited.

### `POST /api/v1/auth/login`

```json
{ "email": "you@example.com", "password": "…" }
```

`200` → token envelope. `401` invalid credentials (same message for unknown
users and wrong passwords).

### `GET /api/v1/auth/me` · `GET /api/v1/auth/me/usage`

Account record and current billing-period usage.

## Targets

`target` accepts four kinds, detected from the value:

| Kind | Example | Scanners |
| --- | --- | --- |
| `domain` | `example.com` | DNS, reverse DNS, TLS, HTTP, tech, exposure, WHOIS, certificate transparency |
| `ip` | `93.184.216.34` | reverse DNS, TLS, HTTP, tech, exposure |
| `email` | `you@example.com` | MX/provider, SPF/DMARC, disposable/role checks, Gravatar, optional HIBP/Hunter |
| `username` | `@ada` | public profile discovery across the curated catalog |

Handles must be prefixed with `@`. Unsafe targets (private, loopback, link-local,
metadata) are rejected with `422` before any request. Email scans never perform
SMTP probing; username scans only read public profile pages.

## Scans

### `POST /api/v1/scans`

```json
{
  "target": "example.com",
  "options": {
    "include_subdomains": true,
    "include_whois": true,
    "include_exposure_checks": true,
    "include_tls": true,
    "include_breach_checks": true
  }
}
```

`202 Accepted`, `Location: /api/v1/scans/{id}`.

| Status | Meaning |
| --- | --- |
| `422` | Malformed or unsafe target (private IP, URL instead of host) |
| `409` | Same target already queued/running for this account |
| `429` | Concurrency or monthly quota exceeded |

Email enrichments: Gravatar and GitHub public commit metadata need no key. HIBP
and Hunter are skipped unless `TP_HIBP_API_KEY` / `TP_HUNTER_API_KEY` are
configured.
Username catalog: 1,019 sites by default (built from Maigret's MIT-licensed
database), extendable with `TP_USERNAME_SITES_PATH`; `TP_USERNAME_MAX_SITES`
caps the work per scan. The loader also accepts Maigret exports and WhatsMyName
exports, so `wmn-data.json` (~700 sites) or a Maigret `data.json` works
unchanged. Username scans get a longer budget (`TP_USERNAME_SCAN_SECONDS`,
default 180s) than other scan kinds, and progress is reported every 25 sites.

### `GET /api/v1/scans`

Query: `limit` (1–100), `offset`, `status`, `search`.

```json
{ "items": [ … ], "total": 42, "limit": 20, "offset": 0 }
```

### `GET /api/v1/scans/{id}`

Returns the scan plus every finding, sorted by severity.

### `GET /api/v1/scans/{id}/findings`

Findings only.

### `POST /api/v1/scans/{id}/cancel`

Marks a queued scan cancelled immediately; a running scan stops between
scanners. `409` if already finished.

### `GET /api/v1/scans/{id}/report?format=md|json`

`md` returns `text/markdown` as a download; `json` returns the full detail
payload.

### `GET /api/v1/scans/{id}/events`

Server-sent events:

```
event: progress
data: {"id":"…","status":"running","stage":"TLS certificate","progress":34,"findings":3,"risk_score":null,"grade":"—","error":null}

event: done
data: {…}
```

### `DELETE /api/v1/scans/{id}`

`204`. Deletes findings with it.

## API keys

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/v1/keys` | Prefixes only, never secrets |
| `POST` | `/api/v1/keys` | `{ "name": "ci" }` → plaintext returned **once** |
| `DELETE` | `/api/v1/keys/{id}` | Revokes (soft delete) |

## System

| Path | Purpose |
| --- | --- |
| `GET /healthz` | `200` healthy, `503` degraded (DB or worker) |
| `GET /metrics` | Prometheus exposition format |
| `GET /api/v1/meta` | Version, plans, scanner list |

## Errors

```json
{
  "type": "https://tracepoint.dev/problems/quota",
  "title": "Monthly scan limit reached",
  "status": 429,
  "detail": "Your Free plan includes 25 scans per month.",
  "scans_used": 25,
  "scans_limit": 25,
  "period_end": "2026-12-31T23:59:59Z"
}
```

Validation errors add `"errors": [{ "field": "target", "message": "…" }]`.

## Rate limits

- Auth endpoints: 12 requests/minute per IP, `Retry-After` on `429`.
- Scans: monthly quota + per-plan concurrency, enforced server-side.
