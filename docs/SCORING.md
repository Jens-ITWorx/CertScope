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

A category without any evidence keeps its starting value of 100. The JSON report marks that: `score.provisional` is `true` when a collector was partial or failed, and `score.unassessed` lists the categories nothing is known about. The interface shows no number for those.

Category scores are clamped separately, so one category can never cost points in another. The caps make sure an average cannot hide a critical problem. Red starts below 75 and green at 90, so a critical TLS finding is always red and any other critical finding is never green. When a cap lowers the score, the report shows the cap, the finding that caused it and the uncapped average.

## Why these weights

- **Trust breaks first.** Something that stops browsers from connecting safely (an expired, mismatched or untrusted certificate, a refused port 443, an HTTPS-to-HTTP downgrade) is *critical* and carries the largest impact.
- **Missing defences are warnings.** HSTS, CSP, frame protection and nosniff reduce the damage of other bugs. A missing control costs more than a weak one, and HSTS (−8) weighs more than CSP (−6) because downgrade protection does not depend on the application.
- **Hygiene and disclosure are informational.** `Server` headers, a missing CAA record or a missing MTA-STS record are reported with remediation but cost nothing. They are worth fixing, yet they are not a posture failure on their own.
- **Positive findings** (`good`) never change the score. They show which controls are already right.

## When a certificate is close to expiry

ACME clients renew once a third of the lifetime is left: 30 days for a 90-day certificate, 15 for a 45-day one and about 2 for a 6-day one. A fixed limit would call every short-lived certificate critical. The limits therefore follow the lifetime (`validTo − validFrom`), with 30 and 14 days as the maximum. In whole days remaining:

| Lifetime | Warning at or below | Critical at or below |
| --- | ---: | ---: |
| 398 days | 30 | 14 |
| 90 days | 26 | 12 |
| 47 days | 13 | 6 |
| 45 days | 12 | 6 |
| 6 days (160 hours) | 1 | 0 |

## What a DNS rule judges

- **Aliases.** A hostname with a CNAME has no MX, NS or TXT records of its own: resolvers return those of the target. Mail and zone rules therefore stay silent for an alias.
- **Inherited DMARC.** Without its own record, a host falls under the policy of its organizational domain. CertScope finds that domain with the DNS tree walk of RFC 9989 and applies `sp=` when present. An inherited policy is only reported for hosts that receive mail.
- **SPF.** The first `all` mechanism decides, or the one behind `redirect=`. Modifiers such as `exp=` may stand after it.

## Rules

| ID | Severity | Impact | Meaning |
| --- | --- | ---: | --- |
| `collector.dns_partial` | info | 0 | Some DNS probes were incomplete |
| `collector.tls_partial` | info | 0 | TLS probe was incomplete (not a refusal) |
| `collector.http_partial` | info | 0 | Some HTTP/HTTPS requests or hops failed |
| `tls.https_unavailable` | critical | −100 | Every address actively refused port 443 |
| `tls.legacy_only` | critical | −50 | Only a TLS 1.0/1.1 handshake completes; no modern one does |
| `tls.verification` | critical | −30 | The certificate chain does not verify, including an expired intermediate |
| `tls.expired` | critical | −35 | The certificate has expired |
| `tls.hostname` | critical | −25 | The certificate does not cover the hostname |
| `tls.not_yet_valid` | critical | −20 | The valid-from date is in the future |
| `tls.expiry_critical` | critical | −15 | At most 14 days remain, or 15% of a shorter lifetime |
| `tls.endpoint_invalid` | warning | −15 | Another address serves an invalid certificate |
| `tls.validity_dates` | warning / critical | −12 | Validity dates are malformed; critical when the certificate is also untrusted |
| `tls.legacy_protocol` | warning | −10 | A TLS 1.0/1.1-only handshake completed |
| `tls.weak_key` | warning | −10 | RSA below 2048 bits or EC below 256 bits |
| `tls.expiry_warning` | warning | −8 | At most 30 days remain, or 30% of a shorter lifetime |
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
| `http.csp_invalid` | warning | −6 | The Content-Security-Policy contains no directive that browsers enforce |
| `http.redirect` | warning | −5 | Port 80 does not redirect to HTTPS |
| `http.hsts_weak` | warning | −4 | HSTS is shorter than one year |
| `http.csp_weak` | warning | −4 | The effective CSP leaves scripts, plugins or `base-uri` unrestricted, or permits unsafe or broad sources |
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
| `dns.spf_permissive` | warning | −5 | SPF authorizes every sender (`+all`) |
| `dns.spf_missing` | warning | −4 | A mail domain has no SPF record |
| `dns.dmarc_missing` | warning | −4 | Neither a mail domain nor its organizational domain has a DMARC record |
| `dns.dmarc_monitor` | info | 0 | DMARC only monitors: `p=none`, `pct=0` or `p=quarantine` in test mode (`t=y`) |
| `dns.dmarc_subdomains` | info | 0 | DMARC is enforced for the domain, but `sp=none` leaves its subdomains open |
| `dns.caa_missing` | info | 0 | No CAA `issue` restriction on the host or its parents |
| `dns.dnssec_unsigned` | info | 0 | Zone apex without a DS record at the parent (not DNSSEC-signed) |
| `dns.mta_sts_missing` | info | 0 | A mail domain publishes no MTA-STS record |
| `dns.no_mail_spoofing` | info / good | 0 | Zone apex without mail: advice, or confirmed SPF `-all` + DMARC `p=reject` including subdomains |
| `tls.trusted` | good | 0 | Trusted, matching certificate that is not close to expiry |
| `tls.modern_transport` | good | 0 | TLS 1.3 negotiated and legacy-only handshakes refused |
| `http.https_redirect` | good | 0 | Port 80 redirects to a validated HTTPS origin |
| `http.hsts_strong` | good | 0 | HSTS of at least one year (with preload readiness) |
| `http.csp_strong` | good | 0 | A restrictive CSP with CSP3 nonce/hash/`strict-dynamic` semantics |
| `dns.caa_present` | good | 0 | CAA restricts which CAs may issue |
| `dns.dnssec_signed` | good | 0 | The parent publishes DS records (with resolver validation status) |
| `dns.mail_auth_enforced` | good | 0 | SPF `-all`/`~all` and DMARC quarantine/reject |

A unit test fails when a rule exists in `lib/inspect/diagnostics.ts` without a row here.
