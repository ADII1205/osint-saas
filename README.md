# Tracepoint

**Passive OSINT reconnaissance for the domains you own.*

Tracepoint queues a scan against a domain, public IP, email address or social
handle, runs the relevant scanners, and turns the raw evidence into a graded
report you can hand to someone else. It is a complete, self-hostable SaaS:
accounts, API keys, quotas, a background worker, a live dashboard and a
documented JSON API..

![Dashboard](docs/screenshot-dashboard.png)
![Username scan](docs/screenshot-username.png)
![Email scan](docs/screenshot-email.png)

---

## What it checks

| Scanner | Category | Signals |
| --- | --- | --- |
| DNS | `dns` | A/AAAA/MX/NS/TXT/SOA/CAA, SPF and DMARC policy quality, single-nameserver risk |
| TLS | `tls` | Chain validity, issuer, SANs, expiry window, protocol version, weak ciphers, self-signed certs |
| HTTP | `http` | Status, redirects, HSTS/CSP/XFO/Referrer/Permissions headers, cookie flags, version disclosure |
| Technology | `tech` | Server, framework, CMS, CDN and analytics fingerprints with the evidence used |
| Exposure | `exposure` | `.git/config`, `.env`, `server-status`, `phpinfo`, backups, config files — with soft-404 detection |
| WHOIS | `whois` | Registrar, creation/expiry dates, transfer lock, privacy redaction, domain age |
| Subdomains | `subdomain` | Certificate-transparency inventory via crt.sh (Cert Spotter fallback), sensitive hostname heuristics |
| Email | `email` | MX routing and provider, SPF/DMARC posture, disposable and role addresses, public Gravatar profile, GitHub accounts linked through public commit metadata, optional HIBP and Hunter enrichment |
| Username | `username` | Public profile discovery across a 1,019-site catalog derived from Maigret, ranked high-traffic first, grouped by category, with impersonation hints |

Email and username targets are first-class: the API accepts `you@example.com`
and `@handle`, validates them, and runs only the scanners that make sense.

### Username coverage

The packaged username catalog holds **1,019 high-traffic sites**, generated from
[Maigret](https://github.com/soxoj/maigret)'s MIT-licensed database by
`scripts/build_username_catalog.py`. A scan checks every site with bounded
concurrency (40 workers, 6s per site, 180s budget) and reports progress every
25 sites, so a full run finishes in about a minute on a normal connection.
Adult, archived, Nitter and search-result URLs are excluded so a 200 response
means a real profile page. Matches are ordered by site traffic rank, so GitHub,
Reddit and friends appear before page 900 of the catalog. Point
`TP_USERNAME_SITES_PATH` at your own JSON to use a larger catalog; Maigret and
WhatsMyName exports load unchanged.

### Email coverage

An email scan resolves MX and provider, checks SPF/DMARC, flags disposable and
role addresses, and looks for public accounts tied to the address:

- **Gravatar** — profile, display name and every linked account the owner published.
- **GitHub** — logins whose public commit metadata lists the address as the author email.
- **HIBP / Hunter** — only when the corresponding API keys are configured.

Identity scans show an investigation-style summary (sites checked, profiles
found, blocked sites or linked accounts) instead of a domain posture grade, and
the page lists **only confirmed profile and account matches**. Infrastructure
notes, unclaimed handles and blocked sites stay in the `.md` / `.json` export so
the report never reads as a wall of "not found". Registration-only services that
hide account existence behind a login form are deliberately not enumerated.

Every finding carries a severity, a human explanation and the raw data behind it.
The posture grade (A–F) is a weighted score: worst finding per category plus a
small volume penalty, capped at 100.

## Architecture

```
                 ┌──────────────────────────────┐
  browser ──────▶│  FastAPI app (app/main.py)   │
                 │  · Jinja2 UI + JSON API      │
                 │  · cookie / Bearer / API key │
                 │  · CSRF + quotas + metrics   │
                 └──────────────┬───────────────┘
                                │  SQLAlchemy 2.0
                                ▼
                 ┌──────────────────────────────┐
                 │  SQLite (WAL)                │
                 │  users · scans · findings    │
                 │  api_keys · queue            │
                 └──────────────┬───────────────┘
                                │  atomic claim
                                ▼
                 ┌──────────────────────────────┐
                 │  In-process worker           │
                 │  asyncio, N concurrent scans │
                 │  ├ dns   ├ tls   ├ http      │
                 │  ├ tech  ├ exposure          │
                 │  ├ whois └ ct logs           │
                 │  ├ email └ username          │
                 └──────────────────────────────┘
```

- **Queue without a broker.** Scans are claimed with a single
  `UPDATE … RETURNING`, so the worker is at-most-once per scan and survives
  crashes (running scans are requeued on boot).
- **Streaming progress.** The UI subscribes to
  `GET /api/v1/scans/{id}/events` (server-sent events) and falls back to
  polling if `EventSource` is unavailable.
- **Everything is an API.** The dashboard is a client of the same public
  endpoints you can call with a key.

## Quickstart

Requires Python 3.11+.

```bash
git clone https://github.com/ADII1205/osint-saas.git
cd osint-saas
python -m venv .venv
.venv\Scripts\Activate.ps1        # Windows; source .venv/bin/activate elsewhere
pip install -e ".[dev]"

cp .env.example .env
python -m app
```

Open <http://127.0.0.1:8000>, create an account and scan a domain you control.

With Docker:

```bash
docker compose up --build
```

## API in 30 seconds

```bash
# register
curl -s localhost:8000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"you@example.com","password":"correct-horse-1"}'

# Set TOKEN to the access_token returned by the registration response:
export TOKEN="<access_token>"

# queue a scan
curl -s localhost:8000/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target":"example.com"}'

# read it back
curl -s localhost:8000/api/v1/scans/$SCAN_ID -H "Authorization: Bearer $TOKEN"

# export
curl -s "localhost:8000/api/v1/scans/$SCAN_ID/report?format=md" -H "Authorization: Bearer $TOKEN"
```

The same endpoints accept email addresses and handles:

```bash
curl -s localhost:8000/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"you@example.com"}'

curl -s localhost:8000/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"@yourhandle"}'
```

Interactive reference: `/api/docs`. Full guide: [`docs/api.md`](docs/api.md).

## How it is put together

```
app/
├── main.py              app factory, middleware, lifespan, security headers
├── config.py            typed settings (TP_* env vars)
├── db.py                engine, WAL pragmas, session factory
├── models.py            User · ApiKey · Scan · Finding
├── schemas.py           request/response contracts
├── security.py          scrypt passwords, JWT, API keys, CSRF, rate limiting
├── targets.py           target normalisation + SSRF guard
├── quotas.py            per-plan limits and usage accounting
├── reporting.py         Markdown report renderer
├── errors.py            RFC 9457 problem+json
├── metrics.py           Prometheus registry
├── routers/             auth · scans · keys · system · ui
├── scanners/            one file per scanner, shared ScanContext
├── services/            orchestrator + in-process worker
├── templates/           Jinja2 (landing, dashboard, scan, keys, docs, status)
└── static/              hand-written CSS + dependency-free JS
tests/                   40+ tests: auth, scans, keys, UI, orchestrator, security
```

### Design decisions

- **No front-end build step.** Server-rendered Jinja with a small hand-written
  stylesheet and ~180 lines of vanilla JS keeps deploys boring and fast.
- **SQLite by default, Postgres-ready.** Everything is SQLAlchemy 2.0; swap
  `TP_DATABASE_URL` and the same code runs on Postgres.
- **Fail soft per scanner.** A dead WHOIS server or blocked crt.sh produces an
  informational finding, not a failed scan.
- **Quotas are server-side.** The UI only reflects what the API enforces.
- **Public data only.** Email scans never probe mailbox existence over SMTP;
  username scans read public profile pages, one request per site, with
  concurrency limits. The catalog is a JSON file you can extend without code;
  Maigret (`checkType`, `absenceStrs`, `presenseStrs`) and WhatsMyName exports
  (`uri_check`, `e_string`, `e_code`) load unchanged. The packaged catalog is
  generated from Maigret's MIT-licensed data by
  `scripts/build_username_catalog.py`.

## Plans

| Plan | Scans / month | Concurrency | API keys |
| --- | --- | --- | --- |
| Free | 25 | 1 | 2 |
| Pro | 300 | 4 | 10 |
| Team | 2,000 | 10 | 50 |

Plans are stored on the user row; there is no payment integration by design.

## Security model

- Passwords hashed with **scrypt** (N=2¹⁴, r=8, p=1, per-password salt).
- Sessions are **HttpOnly, SameSite=Lax** JWTs; cookie-auth mutations require a
  **double-submit CSRF token**.
- API keys are shown once and stored as SHA-256 hashes with a visible prefix.
- **SSRF guard**: targets are normalised, and private, loopback, link-local,
  reserved and cloud-metadata addresses are refused before any request.
- Auth endpoints are rate-limited (12/min/IP); scans are metered per plan.
- HTML responses carry a strict CSP, `X-Frame-Options: DENY`, `nosniff` and a
  referrer policy.
- Errors never leak stack traces; logs are structured and request-scoped.

## Development

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest -q
python -m app            # reload with TP_RELOAD=true
```

## Operational notes

- `GET /healthz` — database + worker state (503 when degraded).
- `GET /metrics` — Prometheus text (requests, scans, queue depth, durations).
- Run the API without a worker (`TP_WORKER_ENABLED=false`) and scale worker
  processes separately when you outgrow one box.
- SQLite runs in WAL mode; put the database on a local disk, not a network
  share.

## Legal

Tracepoint only collects publicly available data, but scanning a system you do
not own can still be illegal where you live. Use it on domains you own or have
written permission to test. The SSRF guard is a safety rail, not a licence.

## License

MIT — see [LICENSE](LICENSE).
