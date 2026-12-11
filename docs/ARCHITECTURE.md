# VulnScan Lite - Architecture

Passive web security scanner. Given a URL it fetches (or loads a recorded observation of) the site, runs checks,
and produces an evidence-based report with a documented 0-100 teaching score and a separate coverage figure.

## 1. Components

| Layer | Path | Responsibility |
|---|---|---|
| Scanner core | `scanner/` | Pure checks and scoring. No web framework, no database. |
| - URL guard | `scanner/urlguard.py` | SSRF protection: http/https only, port allowlist, no URL credentials, every resolved IP must be public. |
| - Checks | `headers.py`, `tls.py`, `cms.py` | CSP, X-Frame-Options, HSTS, HTTPS, certificate validity/expiry/cipher, banners, CMS generator hints. |
| - Scoring | `scoring.py` | Scheme `teaching-v1`: score from evaluated checks only; coverage reported separately. |
| - Remediation | `remediation.py` | "How to fix" snippets per failed or unknown check. |
| - Engine | `engine.py` | Observation in, report out (pure function). |
| - Live fetcher | `fetcher.py` | Optional passive GET with DNS pinning, per-hop validation, redirect/byte/time caps. Off by default. |
| - Week 1 API/CLI | `week1.py`, `__main__.py` | `fetch_headers`, `check_ssl`, `parse_html`, JSON output via `python -m scanner`. |
| Web API | `app/api.py` | Flask endpoints, authentication, rate limits, security headers. |
| Job runner | `app/jobs.py` | Worker threads and a bounded queue; bounded retries; crash recovery. |
| Persistence | `app/store.py` | SQLite: users, hashed tokens, scans, state machine. |
| PDF | `app/pdfreport.py` | Report export (reportlab). |
| Frontend | `app/static/` | Plain HTML/JS: login, scan form, 2-second status polling, gauge, findings table, history. |
| Optional queue | `app/rq_adapter.py` | Redis/RQ adapter. **Not tested.** |

## 2. Request flow

```
Browser --POST /api/scan {url}--> API
   API: authenticate -> rate limit -> validate_url (SSRF) -> allowlist (live mode)
   API: insert scan row (state=queued, opaque id) -> put id on bounded queue -> 202 {id}
Browser polls GET /api/scan/:id/status every 2 s
Worker: queued -> running
   offline mode: look up recorded observation   |  live mode: fetcher (pinned IP, capped)
   scan_observation(obs) -> report (findings, score, grade, coverage)
Worker: running -> completed (report stored)  |  failed (safe error message)
Browser: GET /api/scan/:id -> gauge + table;  GET /api/scan/:id/pdf -> PDF
```

Job states: `queued -> running -> completed | failed`, plus `running -> queued` for one bounded retry.
Illegal transitions are rejected in the database layer.

## 3. Data model (SQLite)

* `users(id, username, salt, pw_hash, created_at)` - passwords hashed with scrypt.
* `tokens(token_hash, user_id, created_at)` - only SHA-256 of the token is stored.
* `scans(id, owner_id, url, state, attempts, created_at, started_at, finished_at, error, scheme_version, score, grade, coverage, report)`.

Scan ids are random 128-bit values. Every read and delete includes `owner_id` in the SQL `WHERE`, so another user's id behaves as "not found".
All timestamps are UTC. A report carries both `observed_at` (when the observation was made, may be null) and `processed_at`.

## 4. Key design decisions

1. **`unknown` is never a pass.** It is left out of the score and lowers coverage; with coverage below 50% no grade is issued.
2. **Presence is not policy.** Header values are evaluated (weak CSP, short HSTS and similar fail).
3. **No stale vulnerability claims.** Banners and CMS versions are reported as unverified hints.
4. **Offline first.** The default mode scans only recorded fixtures; live fetching needs an explicit switch and an allowlist of authorised hosts.
5. **DNS rebinding defence.** The hostname is resolved once per hop and the socket connects to that validated address.
6. **Untrusted output.** Evidence from scanned sites is sanitised, shown with `textContent`, and escaped in the PDF.

## 5. Differences from the original brief

| Brief | This implementation |
|---|---|
| Celery/Redis queue | In-process worker pool; Redis/RQ adapter written but untested |
| React frontend | Plain JavaScript (same API, can be ported) |
| +10 / -10 header points | Weighted checks normalised to 0-100 |

## 6. Remaining limitations

See `docs/THREAT_MODEL.md`: tokens do not expire, rate limiting is in-memory, no domain-ownership proof for self-service live scans,
no data-retention job, live mode tested only against a local server, and a failed certificate check gives no header data.
