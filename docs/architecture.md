# Architecture notes

## Request lifecycle

1. **Middleware** assigns a request id, starts a timer, and adds security
   headers. HTML responses get a strict CSP; API responses stay JSON-friendly.
2. **Auth dependency** resolves Bearer → API key → cookie. The resolved
   `AuthContext` records *how* the caller authenticated, which is what CSRF
   enforcement keys off.
3. **Route handler** validates input with Pydantic v2. Target validation runs
   before any database write, so junk never enters the queue.
4. **Response** passes back through middleware, which records metrics and
   stamps `x-request-id` / `x-response-time`.

Failures raise `Problem`, an `HTTPException` subclass that serialises to
`application/problem+json`. Validation errors are reshaped into the same
envelope so clients only parse one error format.

## Queue design

The worker claims work with one statement:

```sql
UPDATE scans
   SET status = 'running', started_at = :now
 WHERE id IN (
       SELECT id FROM scans
        WHERE status = 'queued' AND cancel_requested = 0
        ORDER BY created_at
        LIMIT :n
 )
RETURNING id
```

Why this shape:

- **Atomic.** No two workers can claim the same row, even without a broker.
- **Backpressure-free.** The number claimed equals free concurrency slots.
- **Crash-safe.** On boot, rows left in `running` are requeued; the orchestrator
  is idempotent for terminal scans.

SQLite is configured with WAL and a 5 s busy timeout, which is enough for one
API process plus one worker process. At higher write rates, point
`TP_DATABASE_URL` at Postgres and run the worker as its own deployment.

## Scan orchestration

`execute_scan` builds one `ScanContext` per scan:

```python
ScanContext(target, kind, options, settings, http_client)
```

Scanners receive it, return `FindingDraft`s, and share `ctx.notes` for cheap
cross-scanner reuse (for example, the technology scanner can read the HTTP
scanner's final URL later).

Failure policy:

| Failure | Behaviour |
| --- | --- |
| `ScannerError` | informational finding, scan continues |
| `asyncio.TimeoutError` | informational "timed out" finding |
| Unexpected exception | logged with traceback, informational finding |
| `InvalidTarget` | scan fails with a user-facing reason |
| Cancelled | status `cancelled`, no further scanners run |

Findings are persisted per scanner, so the UI can render partial results while
the scan is still running. The risk score is computed at the end from the
persisted rows, which keeps the number reproducible from the database alone.

## Scoring

```
score = Σ_categories ( worst_severity_weight + min(5, findings - 1) )
score = min(100, round(score))
```

Weights: info 0, low 4, medium 10, high 22, critical 38. The volume penalty
stops a long tail of low findings from outranking one critical exposure, and
the cap keeps the grade meaningful.

Grade bands: A ≤ 10, B ≤ 25, C ≤ 45, D ≤ 65, E ≤ 85, F > 85.

## Front end

- Server-rendered Jinja2 with a single hand-written stylesheet.
- ~180 lines of vanilla JS: nav toggle, copy buttons, confirm dialogs, and the
  live scan view (SSE with polling fallback).
- No build step, no runtime CDN dependencies, no npm supply chain.

## Security boundaries

| Boundary | Control |
| --- | --- |
| Passwords | scrypt, per-password salt, constant-time compare |
| Sessions | HS256 JWT, HttpOnly + SameSite=Lax cookie, 12 h TTL |
| CSRF | double-submit cookie, checked only for cookie-auth writes |
| API keys | `tp_live_` + 32 random bytes, SHA-256 at rest, prefix for display |
| SSRF | hostname/IP normalisation, private/reserved/metadata rejection, DNS re-check |
| Quotas | counted from the database at write time, not from client hints |
| Output | Jinja autoescaping, JSON-only API, no user HTML rendering |
| Headers | CSP, X-Frame-Options, nosniff, referrer policy |

## Observability

- `/metrics`: request counters by route/status, duration summaries, scan
  counters, queue depth and active scans.
- `/healthz`: database probe + worker liveness (503 when degraded).
- Logs: one line per scan start/finish plus structured exception traces.
