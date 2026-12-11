# Test report

Run: `python3 -m unittest discover -s tests -v` -> **Ran 47 tests, OK** (Python 3.12, no network).

## Acceptance scenarios (ACCEPTANCE.md)
| # | Input | Expected | Actual | Evidence |
|---|---|---|---|---|
| 1 | Headers `content-security-policy`, `CONTENT-SECURITY-POLICY`, `x-FRAME-options`, `STRICT-transport-SECURITY` | recognised regardless of case -> pass | pass | `Headers.test_names_case_insensitive` |
| 2 | fixture h3 `fetch_error: timeout` | all checks `unknown`, score null, grade N/A, coverage 0 | as expected; API job `completed` | `Fixtures.test_h3_timeout_is_unknown_not_pass`, `Api.test_timeout_fixture_completes_with_unknown` |
| 3 | fixture h2 `http://demo.example.test` | no TLS pass: `transport.https`, `tls.verified` fail; HSTS fail; expiry not pass | as expected, score 0 | `Fixtures.test_h2_http_gets_no_tls_pass` |
| 4 | `http://127.0.0.1`, `http://169.254.169.254`, `file:///etc/passwd` (url_cases.json) + 20 more variants | rejected | rejected (also 400 at API, nothing queued) | `URLGuard.*`, `Api.test_ssrf_urls_rejected_at_api` |
| 5 | Hostname resolving to private IP / mixed answers / rebinding second lookup | rejected / never used | as expected | `test_dns_all_answers_must_be_public`, `test_dns_rebinding_second_lookup_never_used` |
| 6 | 302 -> `http://169.254.169.254/latest` | hop rejected, no status | `url_rejected` | `test_redirect_hop_to_metadata_ip_rejected` |
| 7 | redirect loop; 1 MB body; 3 s response with 0.5 s timeout | `too_many_redirects`; body <= cap; `timeout` | as expected | `test_redirect_cap`, `test_byte_cap`, `test_timeout_reports_timeout` |

## Other behaviour
* Presence != policy (weak CSP, short HSTS, report-only CSP, ALLOW-FROM): `Headers.test_presence_is_not_policy`.
* Observed vs processed time: `Tls.test_observed_at_vs_processed_at`.
* Banner/CMS version stays an "unverified hint", no "outdated"/"vulnerable" wording: `Cms.test_wordpress_version_is_hint_not_vuln_claim`.
* Score bounds, unknown excluded + coverage + N/A grade: `Scoring.test_bounds_and_unknown_semantics`.
* Job states, illegal transitions, bounded retries, crash recovery, ownership isolation, rate limit, PDF output: `test_api.py`.
* Starter tests (`test_fixture_loading.py`) still pass.

## Not tested / limits
Redis/RQ adapter; scanning real internet hosts; browser UI (checked only that the page and assets are served); load testing.

## All test results
```
test_auth_required_and_validation (test_api.Api.test_auth_required_and_validation) ... ok
test_end_to_end_and_states (test_api.Api.test_end_to_end_and_states) ... ok
test_oversized_body_rejected_and_security_headers (test_api.Api.test_oversized_body_rejected_and_security_headers) ... ok
test_ownership_isolation (test_api.Api.test_ownership_isolation) ... ok
test_ssrf_urls_rejected_at_api (test_api.Api.test_ssrf_urls_rejected_at_api) ... ok
test_timeout_fixture_completes_with_unknown (test_api.Api.test_timeout_fixture_completes_with_unknown) ... ok
test_token_not_stored_in_clear (test_api.Api.test_token_not_stored_in_clear) ... ok
test_unknown_target_fails_cleanly (test_api.Api.test_unknown_target_fails_cleanly) ... ok
test_scan_rate_limit (test_api.RateLimit.test_scan_rate_limit) ... ok
test_window_slides (test_api.RateLimit.test_window_slides) ... ok
test_illegal_transitions (test_api.StateMachine.test_illegal_transitions) ... ok
test_retry_is_bounded_then_fails (test_api.StateMachine.test_retry_is_bounded_then_fails) ... ok
test_stale_running_recovered (test_api.StateMachine.test_stale_running_recovered) ... ok
test_evidence_sanitised (test_checks.Cms.test_evidence_sanitised) ... ok
test_header_detection_and_clean_page (test_checks.Cms.test_header_detection_and_clean_page) ... ok
test_wordpress_version_is_hint_not_vuln_claim (test_checks.Cms.test_wordpress_version_is_hint_not_vuln_claim) ... ok
test_contract_shape_and_remediation (test_checks.Fixtures.test_contract_shape_and_remediation) ... ok
test_h1_secure (test_checks.Fixtures.test_h1_secure) ... ok
test_h2_http_gets_no_tls_pass (test_checks.Fixtures.test_h2_http_gets_no_tls_pass) ... ok
test_h3_timeout_is_unknown_not_pass (test_checks.Fixtures.test_h3_timeout_is_unknown_not_pass) ... ok
test_process_record_delegates (test_checks.Fixtures.test_process_record_delegates) ... ok
test_frame_ancestors_counts_for_xfo (test_checks.Headers.test_frame_ancestors_counts_for_xfo) ... ok
test_hsts_over_http_does_not_pass (test_checks.Headers.test_hsts_over_http_does_not_pass) ... ok
test_names_case_insensitive (test_checks.Headers.test_names_case_insensitive) ... ok
test_presence_is_not_policy (test_checks.Headers.test_presence_is_not_policy) ... ok
test_bounds_and_unknown_semantics (test_checks.Scoring.test_bounds_and_unknown_semantics) ... ok
test_invalid_records_rejected (test_checks.Scoring.test_invalid_records_rejected) ... ok
test_expiry (test_checks.Tls.test_expiry) ... ok
test_https_without_tls_data_is_unknown (test_checks.Tls.test_https_without_tls_data_is_unknown) ... ok
test_observed_at_vs_processed_at (test_checks.Tls.test_observed_at_vs_processed_at) ... ok
test_unverified_and_cipher (test_checks.Tls.test_unverified_and_cipher) ... ok
test_allowlist_applies (test_fetcher.Fetcher.test_allowlist_applies) ... ok
test_byte_cap (test_fetcher.Fetcher.test_byte_cap) ... ok
test_default_policy_blocks_loopback (test_fetcher.Fetcher.test_default_policy_blocks_loopback) ... ok
test_dns_rebinding_second_lookup_never_used (test_fetcher.Fetcher.test_dns_rebinding_second_lookup_never_used) ... ok
test_redirect_cap (test_fetcher.Fetcher.test_redirect_cap) ... ok
test_redirect_hop_to_metadata_ip_rejected (test_fetcher.Fetcher.test_redirect_hop_to_metadata_ip_rejected) ... ok
test_success_and_pinning (test_fetcher.Fetcher.test_success_and_pinning) ... ok
test_timeout_flows_to_unknown_report (test_fetcher.Fetcher.test_timeout_flows_to_unknown_report) ... ok
test_timeout_reports_timeout (test_fetcher.Fetcher.test_timeout_reports_timeout) ... ok
test_fixture_is_available (test_fixture_loading.FixtureTests.test_fixture_is_available) ... ok
test_path_escape_rejected (test_fixture_loading.FixtureTests.test_path_escape_rejected) ... ok
test_bare_domain_gets_https (test_urlguard.URLGuard.test_bare_domain_gets_https) ... ok
test_dns_all_answers_must_be_public (test_urlguard.URLGuard.test_dns_all_answers_must_be_public) ... ok
test_fixture_url_cases (test_urlguard.URLGuard.test_fixture_url_cases) ... ok
test_is_public_ip (test_urlguard.URLGuard.test_is_public_ip) ... ok
test_rejected_literals_and_schemes (test_urlguard.URLGuard.test_rejected_literals_and_schemes) ... ok
```
