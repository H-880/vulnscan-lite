# VulnScan Lite - Final Report

**Author:** KARTHIK RAJA R   **Repository:** https://github.com/H-880/vulnscan-lite   **Live app:** https://vulnscan-lite-pcz0.onrender.com   **Date:** 18 December 2026

## 1. Summary
VulnScan Lite is a passive web security scanner. A signed-in user submits a URL and receives a health report: a letter grade, a 0-100
teaching score, a separate coverage figure, per-check evidence, ready-to-paste fixes, a PDF/JSON/CSV export, and a history with a
comparison against the previous scan. It performs passive analysis only (GET requests, no attack payloads).

## 2. Deliverables (START_HERE.md "Completion")
| Required | Where |
|---|---|
| Source code | `scanner/`, `app/`, `starter/` |
| Reproducible setup | `README.md` |
| Working local demo | section 4 |
| Tests | `tests/` - 88 passing (`docs/TEST_REPORT.md`) |
| Architecture | `docs/ARCHITECTURE.md` |
| Threat model | `docs/THREAT_MODEL.md` |
| Scanning logic | `docs/SCANNING_LOGIC.md` |
| Remaining limitations | section 6 |

## 3. Timeline coverage
| Week | Goal | Outcome |
|---|---|---|
| 1 Scanner core | fetch headers, check SSL, parse HTML, JSON output | Done: `scanner/week1.py`, `python -m scanner --fixture h1` |
| 2 Async architecture | queue, start/status API, frontend | API, job states and 2-second polling done. Queue is in-process (Redis/RQ adapter untested); production runs scans inside the request. Frontend is plain JavaScript, not React. |
| 3 Report interface | results page, 0-100 scoring, remediation tips | Done, plus dashboard, evidence panel and fix tabs |
| 4 PDF and polish | PDF, rate limiting, deployment | Done; deployed on Render (free plan) |

## 4. Demonstration evidence (add your screenshots)
1. Sign-in screen with the disclaimer banner.
2. Secure site (`https://secure.example.test`): A+, coverage 80%.
3. Weak site (`http://demo.example.test`): F, 6 issues, red MISSING lines in the evidence panel.
4. Timeout site (`https://unknown.example.test`): N/A, nothing counted as a pass.
5. Blocked address (`http://127.0.0.1`): rejected message.
6. Remediation tabs (Nginx / Express / Apache / AI IDE Prompt) and the fix checklist.
7. "Since your last scan" comparison and score trend.
8. PDF report, scan history, dark and light themes.
9. Test run: `Ran 88 tests ... OK`.
10. The live site address bar showing a finished scan.

## 5. Key design decisions
* `unknown` is never a pass; coverage is shown next to the score; no grade below 50% coverage.
* Header presence is not policy: weak CSP, short HSTS and similar fail.
* No stale vulnerability claims: banners and CMS versions are unverified hints.
* Offline by default; live scanning needs an explicit switch and an allowlist.
* SSRF and DNS-rebinding protection with per-hop validation.
* Untrusted data from scanned sites is sanitised everywhere it is shown, exported or put into prompts.

## 6. Remaining limitations
* Job queue is in-process (background threads locally, inline in production); Redis/RQ adapter not tested. Frontend is not React.
* Live scanning was tested with local HTTP and HTTPS test servers and one ordinary request to a public HTTPS site, not across many real sites.
* Render free plan: the service sleeps when idle and accounts and history reset on restart.
* No password reset; no proof-of-ownership check for self-service live scans; rate limiting is in memory.
* Not yet checked: CORS, cookie flags, exposed paths, SPF/DMARC.

## 7. Possible next steps
External database for persistent data; Redis queue; domain-ownership verification; extra checks (cookies, CORS, SPF/DMARC); grade badge; sites dashboard; React frontend.
