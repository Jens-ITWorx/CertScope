# Scoring methodology

CertScope scores only what it observed. Every rule is deterministic, has a stable ID and points at the evidence it used. A failed probe (a timeout, a DNS error, an unreachable address) never deducts points by itself; it adds an informational `collector.*` finding instead. The one exception is an actual observation of failure: every address actively refusing port 443 (`tls.https_unavailable`).

## Formula

```text
category = clamp(100 + sum of that category's negative impacts, 0, 100)   for DNS, TLS, HTTP
average  = round((DNS + TLS + HTTP) / 3)
overall  = min(average, 49)   if any TLS finding is critical
         = min(average, 79)   if any other finding is critical
         = average            otherwise
```

Category scores are clamped separately, so one category can never cost points in another. The caps make sure an average cannot hide a critical problem. Red starts below 75 and green at 90, so a critical TLS finding is always red and any other critical finding is never green. When a cap lowers the score, the report shows the cap, the finding that caused it and the uncapped average.

## Why these weights

- **Trust breaks first.** Something that stops browsers from connecting safely (an expired, mismatched or untrusted certificate, a refused port 443, an HTTPS-to-HTTP downgrade) is *critical* and carries the largest impact.
- **Missing defences are warnings.** HSTS, CSP, frame protection and nosniff reduce the damage of other bugs. A missing control costs more than a weak one, and HSTS (−8) weighs more than CSP (−6) because downgrade protection does not depend on the application.
- **Hygiene and disclosure are informational.** `Server` headers, a missing CAA record or a missing MTA-STS record are reported with remediation but cost nothing. They are worth fixing, yet they are not a posture failure on their own.
- **Positive findings** (`good`) never change the score. They show which controls are already right.

## Rules

| ID | Severity | Impact | Meaning |
| --- | --- | ---: | --- |
| `collector.dns_partial` | info | 0 | Some DNS probes were incomplete |
| `collector.tls_partial` | info | 0 | TLS probe was incomplete (not a refusal) |
| `collector.http_partial` | info | 0 | Some HTTP/HTTPS requests or hops failed |
| `tls.https_unavailable` | critical | −100 | Every address actively refused port 443 |
| `tls.verification` | critical | −30 | The certificate chain does not verify |
| `tls.expired` | critical | −35 | The certificate has expired |
| `tls.hostname` | critical | −25 | The certificate does not cover the hostname |
| `tls.not_yet_valid` | critical | −20 | The valid-from date is in the future |
| `tls.expiry_critical` | critical | −15 | 14 days or less of validity remain |
| `tls.endpoint_invalid` | warning | −15 | Another address serves an invalid certificate |
| `tls.validity_dates` | warning | −12 | Validity dates are malformed |
| `tls.legacy_protocol` | warning | −10 | A TLS 1.0/1.1-only handshake completed |
| `tls.weak_key` | warning | −10 | RSA below 2048 bits or EC below 256 bits |
| `tls.expiry_warning` | warning | −8 | 15–30 days of validity remain |
| `tls.endpoint_certificates_differ` | info | 0 | Addresses serve different but valid certificates |
| `tls.ipv6_refused` | info | 0 | IPv4 serves HTTPS but a published IPv6 address refuses port 443 |
| `http.https_downgrade` | critical | −15 | The HTTPS redirect chain leaves HTTPS |
| `http.terminal_server_error` | critical | −10 | The final HTTPS response is a 5xx |
| `http.redirect_loop` | warning | −8 | The redirect chain loops |
| `http.redirect_blocked` | warning | −8 | A redirect target was blocked by policy |
| `http.hsts_missing` | warning | −8 | No HSTS header |
| `http.hsts_disabled` | warning | −8 | HSTS `max-age=0` |
| `http.hsts_invalid` | warning | −6 | The HSTS header is malformed |
| `http.csp_missing` | warning | −6 | No Content-Security-Policy |
| `http.redirect` | warning | −5 | Port 80 does not redirect to HTTPS |
| `http.hsts_weak` | warning | −4 | HSTS is shorter than one year |
| `http.csp_weak` | warning | −4 | The effective CSP permits unsafe or broad script sources |
| `http.frame_protection` | warning | −4 | No or weak clickjacking protection |
| `http.terminal_client_error` | warning | −4 | The final HTTPS response is a 4xx |
| `http.nosniff_missing` | warning | −3 | No `X-Content-Type-Options` |
| `http.nosniff_invalid` | warning | −3 | `X-Content-Type-Options` is not `nosniff` |
| `http.cookie_insecure` | warning | −3 | A cookie on the final response lacks `Secure` |
| `http.referrer_policy` | warning | −2 | Referrer-Policy is weak or invalid |
| `http.referrer_policy_missing` | warning | −2 | No Referrer-Policy |
| `http.redirect_limit` | info | 0 | The redirect chain hit the three-hop limit |
| `http.server_disclosure` | info | 0 | A `Server` header is present |
| `http.powered_by_disclosure` | info | 0 | An `X-Powered-By` header is present |
| `http.cookie_flags` | info | 0 | A cookie lacks `HttpOnly` or `SameSite` |
| `dns.spf_multiple` | critical | −10 | More than one SPF record |
| `dns.dmarc_multiple` | warning | −6 | More than one DMARC record |
| `dns.dmarc_invalid` | warning | −6 | The DMARC record is malformed |
| `dns.mx_invalid` | warning | −6 | MX answer data is malformed |
| `dns.spf_lookup_limit` | warning | −6 | SPF needs more than 10 DNS lookups |
| `dns.spf_permissive` | warning | −5 | SPF ends in `+all` |
| `dns.spf_missing` | warning | −4 | A mail domain has no SPF record |
| `dns.dmarc_missing` | warning | −4 | A mail domain has no DMARC record |
| `dns.dmarc_monitor` | info | 0 | DMARC `p=none` or `pct=0` |
| `dns.caa_missing` | info | 0 | No CAA policy on the host or its parents |
| `dns.dnssec_unsigned` | info | 0 | Zone apex without a DS record at the parent (not DNSSEC-signed) |
| `dns.mta_sts_missing` | info | 0 | A mail domain publishes no MTA-STS record |
| `dns.no_mail_spoofing` | info / good | 0 | Zone apex without mail: advice, or confirmed SPF `-all` + DMARC `p=reject` |
| `tls.trusted` | good | 0 | Trusted, matching certificate with more than 30 days left |
| `tls.modern_transport` | good | 0 | TLS 1.3 negotiated and legacy-only handshakes refused |
| `http.https_redirect` | good | 0 | Port 80 redirects to a validated HTTPS origin |
| `http.hsts_strong` | good | 0 | HSTS of at least one year (with preload readiness) |
| `http.csp_strong` | good | 0 | A restrictive CSP with CSP3 nonce/hash/`strict-dynamic` semantics |
| `dns.caa_present` | good | 0 | CAA restricts which CAs may issue |
| `dns.dnssec_signed` | good | 0 | The parent publishes DS records (with resolver validation status) |
| `dns.mail_auth_enforced` | good | 0 | SPF `-all`/`~all` and DMARC quarantine/reject |

A unit test fails when a rule exists in `lib/inspect/diagnostics.ts` without a row here.
