# VulnScan Lite

Passive web security health scanner. Enter a website you own and get a grade, a 0-100 teaching score (with coverage shown
separately), per-check evidence, ready-to-paste fixes, a PDF report and a scan history.

**Live demo:** https://vulnscan-lite-pcz0.onrender.com  (free plan: the first load after a quiet period can take about a minute)

## Features
* **Scanner core** (`scanner/`): security headers (CSP, X-Frame-Options, HSTS), HTTPS, certificate validity/expiry/cipher, server banners, CMS hints.
* **Honest scoring** (`teaching-v1`): `unknown` is never a pass; coverage is reported next to the score.
* **Dashboard:** posture card, clickable check matrix, annotated HTTP response evidence, dark and light themes.
* **Fixes:** Nginx, Apache, Express (Helmet) settings and an AI-assistant prompt, each with a copy button; fix checklist with progress.
* **Reports:** PDF, JSON and CSV export; comparison with the previous scan; score trend; scan history.
* **Safety:** SSRF and DNS-rebinding protection, authorised-targets allowlist for live mode, per-user data isolation, login expiry (7 days), rate limits.

## Quick start (Python 3.10+)
```bash
pip install flask reportlab
python -m unittest discover -s tests -t . -v     # 88 tests, no network needed
python -m app.api                                # http://127.0.0.1:5000
python -m scanner --fixture h1                   # Week 1: scanner core as JSON
```
Sign up, then scan one of the offline demo sites (`https://secure.example.test`, `http://demo.example.test`, `https://unknown.example.test`).

## Layout
| Path | Purpose |
|---|---|
| `scanner/` | Checks, scoring, remediation tips, SSRF guard, optional live fetcher, config generator |
| `app/` | Flask API, job runner, SQLite store, rate limiter, PDF, comparison, dashboard (`app/static`) |
| `starter/core.py` | Starter contract (`load_fixture`, `process_record`) |
| `docs/` | Architecture, scanning logic, threat model, test report, final report |

## API
`POST /api/register|login` -> `{token}` · `POST /api/scan {url}` · `GET /api/scan/:id/status` · `GET /api/scan/:id` (report + comparison) ·
`GET /api/scan/:id/pdf` · `GET /api/scan/:id/config?server=nginx|apache|express|prompt` · `GET /api/history` · `DELETE /api/scan/:id`.
Auth: `Authorization: Bearer <token>`.

## Modes
* **Demo (default):** the three recorded demo sites (`fixtures/http_observations.json`) are scanned without touching the network.
* **Live (opt-in):** your own sites are fetched for real, passively (GET only). Set two environment variables, for example on Render under *Environment*:
  `VULNSCAN_ALLOW_LIVE=1` and `VULNSCAN_ALLOWED_HOSTS=myblog.com,www.myblog.com` (comma-separated hosts you own, without `https://`).
  Locally: `VULNSCAN_ALLOW_LIVE=1 VULNSCAN_ALLOWED_HOSTS=myblog.com python -m app.api`.
  Only listed hosts can be scanned live; the demo sites keep working; every redirect hop must also be on the list (add the `www` host too).

## Deviations from the brief
* Frontend is plain JavaScript (no React build step); the API is unchanged if you port it.
* The job queue runs inside the app (background threads locally; scans run inside the request in production). `app/rq_adapter.py` is an **untested** Redis/RQ adapter.
* The score is normalised to 0-100 instead of raw +10/-10 sums (see `docs/SCANNING_LOGIC.md`).
* Deployed on Render's free plan: the service sleeps when idle and its data resets on restart.
