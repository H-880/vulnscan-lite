# Test report

Run: `python -m unittest discover -s tests -t . -v` -> **Ran 88 tests, OK** (Python 3.12, no network).

## Acceptance scenarios (ACCEPTANCE.md)
| # | Input | Expected | Actual | Evidence |
|---|---|---|---|---|
| 1 | Header names in any case | recognised | pass | `Headers.test_names_case_insensitive` |
| 2 | fixture h3 `fetch_error: timeout` | all `unknown`, no score, grade N/A, coverage 0 | as expected | `Fixtures.test_h3_timeout_is_unknown_not_pass` |
| 3 | fixture h2 (plain HTTP) | no TLS pass; HSTS fail | as expected, score 0 | `Fixtures.test_h2_http_gets_no_tls_pass` |
| 4 | `http://127.0.0.1`, `http://169.254.169.254`, `file:///etc/passwd` and 20+ variants | rejected | rejected, also 400 at the API | `URLGuard.*`, `test_ssrf_urls_rejected_at_api` |
| 5 | hostname resolving to a private IP, mixed answers, changing DNS | rejected / second lookup never used | as expected | `test_dns_all_answers_must_be_public`, `test_dns_rebinding_second_lookup_never_used` |
| 6 | redirect to `http://169.254.169.254` | hop rejected | `url_rejected` | `test_redirect_hop_to_metadata_ip_rejected` |
| 7 | redirect loop, 1 MB body, slow response | capped / timeout | as expected | `test_redirect_cap`, `test_byte_cap`, `test_timeout_reports_timeout` |

## Features added after the first version
* Comparison with the previous scan, never across users or sites: `test_batch1.py`.
* Login expiry (7 days): `TokenExpiry`.
* Config generator (Nginx, Apache, Express, AI prompt) built from failed checks only: `test_batch2.py`, `test_batch3.py`.
* Report carries capped, sanitised response headers: `test_report_includes_capped_sanitised_http_evidence`.
* Browser checks (manual/automated, not in the unit-test count): dashboard on desktop and phone, dark and light themes, checklist persistence, JSON and CSV export, password eye button.

## Reliability fixes
* **Scans run inside the request in production** (`wsgi.py`), so they never depend on a background thread on a small free server: `test_inline.py`.
* **Demo data that does not age:** recorded observations are judged as of their recording time (`scanner/fixtures.py`). Before this fix the demo certificate
  (valid until 2027-01-01) would have turned into "expiring" and the secure demo site would have dropped from A+ to B+: `DemoDataDoesNotAge`.

* **Live HTTPS bug found and fixed before going live:** a real HTTPS scan crashed because the certificate was read after the server had closed the connection.
  It is now read during the handshake. Regression tests use a real local HTTPS server with a test certificate (`test_https_live.py`).
* **Live and demo modes together:** authorised hosts are fetched live, the three demo sites keep using recorded data, other hosts are refused (`test_live_hybrid.py`).
* A manual check of the live path against one public HTTPS site returned all 9 checks (100% coverage, TLS 1.3, certificate expiry read).

## Not tested / limits
Redis/RQ adapter; scanning many different real sites; load testing; accessibility audit.

## All 88 tests
```
test_auth_required_and_validation  [test_api.Api]
test_end_to_end_and_states  [test_api.Api]
test_oversized_body_rejected_and_security_headers  [test_api.Api]
test_ownership_isolation  [test_api.Api]
test_ssrf_urls_rejected_at_api  [test_api.Api]
test_timeout_fixture_completes_with_unknown  [test_api.Api]
test_token_not_stored_in_clear  [test_api.Api]
test_unknown_target_fails_cleanly  [test_api.Api]
test_scan_rate_limit  [test_api.RateLimit]
test_window_slides  [test_api.RateLimit]
test_illegal_transitions  [test_api.StateMachine]
test_retry_is_bounded_then_fails  [test_api.StateMachine]
test_stale_running_recovered  [test_api.StateMachine]
test_comparison_never_crosses_users  [test_batch1.Api]
test_first_scan_has_no_comparison_second_does  [test_batch1.Api]
test_other_site_is_not_compared  [test_batch1.Api]
test_fixed_and_new_and_delta  [test_batch1.Compare]
test_no_delta_when_schemes_differ_or_score_missing  [test_batch1.Compare]
test_api_returns_401_after_expiry  [test_batch1.TokenExpiry]
test_expired_token_refused_and_deleted  [test_batch1.TokenExpiry]
test_endpoint_owner_only_and_validation  [test_batch2.Api]
test_apache_for_weak_http_site  [test_batch2.ConfigGen]
test_bad_server_and_hostile_host  [test_batch2.ConfigGen]
test_nginx_for_weak_http_site  [test_batch2.ConfigGen]
test_passing_and_unknown_checks_not_included  [test_batch2.ConfigGen]
test_api_accepts_new_servers  [test_batch3.Backend]
test_express_and_prompt  [test_batch3.Backend]
test_prompt_never_contains_site_provided_text  [test_batch3.Backend]
test_report_includes_capped_sanitised_http_evidence  [test_batch3.Backend]
test_timeout_has_no_http_block  [test_batch3.Backend]
test_evidence_sanitised  [test_checks.Cms]
test_header_detection_and_clean_page  [test_checks.Cms]
test_wordpress_version_is_hint_not_vuln_claim  [test_checks.Cms]
test_contract_shape_and_remediation  [test_checks.Fixtures]
test_h1_secure  [test_checks.Fixtures]
test_h2_http_gets_no_tls_pass  [test_checks.Fixtures]
test_h3_timeout_is_unknown_not_pass  [test_checks.Fixtures]
test_process_record_delegates  [test_checks.Fixtures]
test_frame_ancestors_counts_for_xfo  [test_checks.Headers]
test_hsts_over_http_does_not_pass  [test_checks.Headers]
test_names_case_insensitive  [test_checks.Headers]
test_presence_is_not_policy  [test_checks.Headers]
test_bounds_and_unknown_semantics  [test_checks.Scoring]
test_invalid_records_rejected  [test_checks.Scoring]
test_expiry  [test_checks.Tls]
test_https_without_tls_data_is_unknown  [test_checks.Tls]
test_observed_at_vs_processed_at  [test_checks.Tls]
test_unverified_and_cipher  [test_checks.Tls]
test_allowlist_applies  [test_fetcher.Fetcher]
test_byte_cap  [test_fetcher.Fetcher]
test_default_policy_blocks_loopback  [test_fetcher.Fetcher]
test_dns_rebinding_second_lookup_never_used  [test_fetcher.Fetcher]
test_redirect_cap  [test_fetcher.Fetcher]
test_redirect_hop_to_metadata_ip_rejected  [test_fetcher.Fetcher]
test_success_and_pinning  [test_fetcher.Fetcher]
test_timeout_flows_to_unknown_report  [test_fetcher.Fetcher]
test_timeout_reports_timeout  [test_fetcher.Fetcher]
test_fixture_is_available  [test_fixture_loading.FixtureTests]
test_path_escape_rejected  [test_fixture_loading.FixtureTests]
test_full_report_from_live_https  [test_https_live.HttpsFetch]
test_trusted_certificate_is_read_even_when_the_server_closes_the_connection  [test_https_live.HttpsFetch]
test_untrusted_certificate_is_reported_as_unverified  [test_https_live.HttpsFetch]
test_explicit_observed_at_is_kept  [test_inline.DemoDataDoesNotAge]
test_live_style_observation_without_timestamp_is_judged_now  [test_inline.DemoDataDoesNotAge]
test_recorded_site_is_judged_at_recording_time_not_today  [test_inline.DemoDataDoesNotAge]
test_background_queue_still_works_when_not_inline  [test_inline.Inline]
test_inline_failure_is_reported_not_raised  [test_inline.Inline]
test_inline_retry_is_bounded  [test_inline.Inline]
test_production_entry_point_runs_scans_inline  [test_inline.Inline]
test_scan_completes_inside_the_request_without_threads  [test_inline.Inline]
test_authorised_host_is_fetched_live  [test_live_hybrid.LiveHybrid]
test_config_lists_demo_and_live_hosts  [test_live_hybrid.LiveHybrid]
test_demo_mode_unchanged_when_live_is_off  [test_live_hybrid.LiveHybrid]
test_demo_sites_still_use_recorded_data_in_live_mode  [test_live_hybrid.LiveHybrid]
test_other_hosts_are_refused  [test_live_hybrid.LiveHybrid]
test_private_addresses_still_rejected_in_live_mode  [test_live_hybrid.LiveHybrid]
test_unreachable_authorised_host_reports_unknown_not_pass  [test_live_hybrid.LiveHybrid]
test_bare_domain_gets_https  [test_urlguard.URLGuard]
test_dns_all_answers_must_be_public  [test_urlguard.URLGuard]
test_fixture_url_cases  [test_urlguard.URLGuard]
test_is_public_ip  [test_urlguard.URLGuard]
test_rejected_literals_and_schemes  [test_urlguard.URLGuard]
test_check_ssl_rejects_unsafe_and_http  [test_week1.Week1]
test_cli_fixture_json  [test_week1.Week1]
test_cli_output_file  [test_week1.Week1]
test_cli_refuses_without_live_and_unsafe_url  [test_week1.Week1]
test_live_pipeline_against_local_server  [test_week1.Week1]
test_parse_html  [test_week1.Week1]
```
