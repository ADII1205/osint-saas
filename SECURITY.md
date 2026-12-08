# Security policy

## Reporting a vulnerability

Open a private security advisory on GitHub, or email the maintainer listed on
the repository profile. Please include:

- affected version or commit,
- a minimal reproduction (request, target, configuration),
- impact and any suggested fix.

You can expect an acknowledgement within 72 hours and a fix or mitigation
within 14 days for confirmed issues.

## Scope

In scope:

- authentication and session handling (JWT, cookies, CSRF, API keys),
- authorisation between accounts (scan and key isolation),
- the SSRF guard in `app/targets.py`,
- injection into rendered templates or reports,
- quota and rate-limit bypasses,
- credential or secret disclosure.

Out of scope:

- findings produced by scanners about third-party domains,
- denial of service through intentionally expensive scans on your own account,
- missing hardening headers on the API docs page (`/api/docs`, which loads CDN
  assets for the interactive explorer).

## Design notes

- Passwords use scrypt with a per-password salt.
- API keys are stored as SHA-256 hashes; the plaintext is returned once.
- Cookie-authenticated writes require a double-submit CSRF token.
- Targets are normalised and resolved before scanning; private, loopback,
  link-local, reserved and metadata addresses are rejected.
- Scans are capped by findings count, per-scanner timeout and total timeout.
