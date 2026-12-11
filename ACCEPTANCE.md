# Acceptance scenarios

- Header names case-insensitive.
- timeout reports unknown.
- HTTP does not get TLS pass.
- loopback/link-local/private addresses and non-HTTP schemes rejected for remote scanner.
- validate DNS and every redirect hop.
- cap response bytes/time/redirects.

Record input, expected result, actual result and evidence in your test report. Implement both success and failure paths; bundled tests are only a starting check.
