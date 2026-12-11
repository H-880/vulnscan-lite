# VulnScan Lite

Passive web security health scanner: header analysis, TLS evaluation, CMS detection, a documented
0-100 teaching score with separate coverage, remediation tips, async jobs, PDF export and per-user history.

## Quick start (Python 3.10+; only Flask + reportlab needed)
```bash
pip install flask reportlab
python3 -m unittest discover -s tests -v      # 47 tests, no network needed
python3 -m app.api                            # http://127.0.0.1:5000
```
Register, then scan one of the offline demo targets shown on the page
(`https://secure.example.test`, `http://demo.example.test`, `https://unknown.example.test`).

## Layout
| Path | Purpose |
|---|---|
| `scanner/` | Check modules (`headers`, `tls`, `cms`), `scoring`, `remediation`, `engine`, `urlguard` (SSRF), `fetcher` (live, optional) |
| `app/` | Flask API (`api.py`), job runner (`jobs.py`), SQLite store, rate limiter, PDF, static frontend |
| `starter/core.py` | Starter contract: `load_fixture`, `process_record` (now implemented) |
| `docs/` | `SCANNING_LOGIC.md`, `THREAT_MODEL.md`, `TEST_REPORT.md` |

## API
`POST /api/register|login` -> `{token}` · `POST /api/scan {url}` -> 202 `{id,state}` ·
`GET /api/scan/:id/status` · `GET /api/scan/:id` (report) · `GET /api/scan/:id/pdf` ·
`GET /api/history` · `DELETE /api/scan/:id`. Auth: `Authorization: Bearer <token>`.

## Modes
* **Offline (default):** scans use recorded observations in `fixtures/http_observations.json`; nothing touches the network.
* **Live (opt-in):** `VULNSCAN_ALLOW_LIVE=1 VULNSCAN_ALLOWED_HOSTS=myblog.com,www.myblog.com python3 -m app.api`.
  Only hosts on the allowlist (your own sites) can be scanned. Live mode is implemented and tested against a
  local server, but has not been run against real internet sites in this build.

## Deviations from the brief (deliberate)
* Frontend is dependency-free vanilla JS (no npm build) instead of React, so it runs anywhere; the API is unchanged if you port it.
* Job queue is an in-process worker pool by default; `app/rq_adapter.py` is an **untested** Redis/RQ adapter.
* Score is normalised 0-100 (see `docs/SCANNING_LOGIC.md`) rather than raw +10/-10 sums.
* Rate limiter is in-memory (single process). Use Redis-backed limiting if you run several processes.
