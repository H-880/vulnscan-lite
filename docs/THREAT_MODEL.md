# Threat model

## Assets and trust boundaries
* **Assets:** scanner host/internal network (must not be reachable through the scanner), user accounts/tokens, scan history, report integrity, availability.
* **Boundaries:** Browser -> API (untrusted input: URLs, JSON) · API -> scanner engine · Scanner -> target website (**untrusted output**: headers/HTML) · API -> SQLite.

## Misuse and failure cases
| Threat | Control | Evidence (tests) |
|---|---|---|
| SSRF to loopback/metadata/private/link-local, `file:` etc. | `urlguard`: http/https only, port allowlist, no URL credentials, reject all non-global IPs incl. IPv4-mapped/NAT64/6to4, odd notations (`2130706433`, `0x7f.1`) | `test_urlguard`, `test_ssrf_urls_rejected_at_api` |
| DNS returns mixed public+private | every answer must be public | `test_dns_all_answers_must_be_public` |
| DNS rebinding (TOCTOU) | resolve once, connect to the validated IP (pinned), keep Host/SNI | `test_dns_rebinding_second_lookup_never_used` |
| Redirect into internal network | manual redirects, full validation per hop, max 3 | `test_redirect_hop_to_metadata_ip_rejected`, `test_redirect_cap` |
| Resource exhaustion (big/slow responses, job flood) | byte cap, per-socket + total deadline, bounded queue, per-user/IP rate limits, 16 KB request cap | `test_byte_cap`, `test_timeout_reports_timeout`, `RateLimit` |
| Scanning sites you don't own | live mode off by default; allowlist of authorised hosts on submit **and every redirect hop**; passive GET only; disclaimer banner | `test_allowlist_applies` |
| Cross-user data access (IDOR) | ownership in the SQL `WHERE`; opaque 128-bit ids; non-owner gets 404 | `test_ownership_isolation` |
| XSS via scanned site's headers/HTML | evidence control-char stripped & length-capped; UI uses `textContent` only; strict CSP; PDF text escaped | `test_evidence_sanitised`, CSP header |
| Credential/secret leakage | scrypt password hashes; tokens stored as SHA-256; logs carry job ids only; internal errors replaced by generic messages | `test_token_not_stored_in_clear`, `test_retry_is_bounded_then_fails` |
| Brute force | per-IP limiter on register/login; generic error; constant-work verify | `test_auth_required_and_validation` |
| Misleading results | `unknown` never pass; coverage shown; banners = hints; versioned scheme | `test_checks` |
| Worker crash | stale `running` jobs -> `failed` on startup; illegal transitions rejected | `StateMachine` |

## Controls and evidence
See `docs/TEST_REPORT.md` for input / expected / actual per scenario.

## Data retention and deletion
Stored: username, password hash, token hashes, scan URL, report JSON, UTC timestamps. Users can delete any of their scans
(`DELETE /api/scan/:id`). No retention job is implemented: **TODO for deployment** (e.g. purge scans older than 90 days).

## Residual limitations
* Rate limiter and queue are in-process; tokens never expire and there is no logout-revoke/password reset.
* Allowlist is operator-configured; there is no DNS-TXT/file-based domain-ownership proof for self-service users.
* `remote_addr` is used for IP limits; behind a reverse proxy configure trusted proxy headers.
* Live mode was validated against a local test server only; no real-internet run. Certificate failures give no header data (all other checks `unknown`).
* Cipher strength reflects the one negotiated suite, not a full cipher enumeration. Run over HTTPS (reverse proxy) in deployment.
