# Demo evidence

- [x] Fixture import and provenance explained - `fixtures/` are the bundled fictional observations; `starter/core.load_fixture` blocks path escape; api loads them read-only.
- [x] Main project workflow demonstrated - register -> scan `https://secure.example.test` -> poll status -> report/gauge -> PDF -> history.
- [x] Empty, invalid, duplicate and error cases handled - empty/invalid URLs (400), duplicate username (409), timeout fixture (unknown), no-fixture target (failed job), 413, 429.
- [x] Authorization and data isolation verified - `Api.test_ownership_isolation`.
- [x] Test results and remaining scope recorded - `docs/TEST_REPORT.md`, limits in `docs/THREAT_MODEL.md`.
- [x] Optional provider configuration documented without secrets - README (live mode env vars, RQ adapter). No secrets in repo.
