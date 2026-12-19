# Threat model

## Assets and trust boundaries
* **Assets:** the scanner host and its network (must not be reachable through the scanner), accounts and tokens, scan history, report integrity, availability.
* **Boundaries:** Browser -> API (untrusted JSON/URLs) · API -> scanner engine · Scanner -> target website (**untrusted output**: headers and HTML) · API -> SQLite · User -> AI assistant (via the generated prompt).

## Misuse and failure cases
| Threat | Control | Evidence (tests) |
|---|---|---|
| SSRF to loopback, metadata, private or link-local addresses, `file:` etc. | `urlguard`: http/https only, port allowlist, no URL credentials, all non-global IPs rejected (incl. IPv4-mapped, NAT64, odd notations) | `test_urlguard`, `test_ssrf_urls_rejected_at_api` |
| DNS answers mixing public and private IPs | every answer must be public | `test_dns_all_answers_must_be_public` |
| DNS rebinding | resolve once, connect to the validated IP, keep Host/SNI | `test_dns_rebinding_second_lookup_never_used` |
| Redirect into the internal network | manual redirects, full validation per hop, max 3 | `test_redirect_hop_to_metadata_ip_rejected`, `test_redirect_cap` |
| Resource exhaustion | byte cap, per-socket and total deadline, bounded queue, per-user and per-IP rate limits, 16 KB request cap | `test_byte_cap`, `test_timeout_reports_timeout`, `RateLimit` |
| Scanning sites you do not own | live mode off by default; allowlist applies on submit and on every redirect hop; passive GET only; disclaimer banner | `test_allowlist_applies` |
| Cross-user access (IDOR) | ownership inside the SQL `WHERE`; opaque 128-bit ids; non-owner gets 404 (also for comparison, config and PDF) | `test_ownership_isolation`, `test_comparison_never_crosses_users` |
| XSS from the scanned site | evidence stripped of control characters and capped; UI uses `textContent` only; strict CSP; PDF text escaped | `test_evidence_sanitised`, `test_report_includes_capped_sanitised_http_evidence` |
| Spreadsheet formula injection via CSV export | cells starting with `= + - @` are prefixed with `'` | browser-tested |
| Prompt injection into the user's AI assistant | the prompt is built only from our own check names and tips, never from site-provided text | `test_prompt_never_contains_site_provided_text` |
| Config-generator output injection | hostname validated against a strict pattern before use | `test_bad_server_and_hostile_host` |
| Secret leakage | scrypt password hashes; tokens stored as SHA-256; job ids only in logs; internal errors replaced with generic text | `test_token_not_stored_in_clear`, `test_retry_is_bounded_then_fails` |
| Stolen or forgotten login | tokens expire after 7 days; the app logs the user out with a clear message | `TokenExpiry` |
| Brute force | per-IP limiter on register/login; generic error message | `test_auth_required_and_validation` |
| Misleading results | `unknown` never counts as pass; coverage shown; banners are hints; versioned scheme | `test_checks` |
| Worker crash | stale `running` jobs become `failed` on startup; illegal transitions rejected | `StateMachine` |

## Data retention and deletion
Stored: username, password hash, token hashes, scan URL, report JSON, UTC timestamps. Users can delete any of their own scans. The fix-checklist ticks are kept only in the user's own browser.
There is no automatic retention job (to do for a real deployment, e.g. purge scans after 90 days).

## Residual limitations
* No password reset or change page; no proof-of-ownership check for self-service live scans (allowed hosts are set by the operator).
* The rate limiter and job queue are in memory, so they work for a single process only.
* On Render's free plan the service sleeps when idle and **all data resets on restart**.
* Live mode was tested with local HTTP and HTTPS test servers and one ordinary request to a public HTTPS site, not across many real sites.
* A failed certificate check gives no header data, so the other checks show `unknown`.
* The cipher check reflects only the negotiated suite, not a full enumeration.
* Not checked yet: CORS, cookie flags, exposed paths, SPF/DMARC (they would change the scoring).
