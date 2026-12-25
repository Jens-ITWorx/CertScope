# Security policy

CertScope is intentionally a bounded single-host inspector, not a network scanner or a general-purpose fetch proxy.

## Security boundaries

- Input is one normalized DNS hostname. URLs, credentials, IP literals and malformed hostnames are rejected; Unicode names are converted to their ASCII IDN form before policy checks.
- A and AAAA resolution is performed before connection. Every answer is validated as public unicast before any candidate is attempted. If one family fails, the other safe family can continue as partial evidence; if no safe address exists, inspection stops.
- HTTP and HTTPS use only ports 80 and 443. Redirects are restricted to HTTP(S), revalidated and re-resolved for every hop, limited to three hops, and policy-rejected targets are surfaced as evidence without a request. HTTPS-to-HTTP downgrade is explicitly blocked.
- Redirect evidence redacts URL userinfo before it is returned or exported; the raw redirect is only used transiently to enforce the credential policy.
- HTTP and TLS connect directly to the validated IP address while preserving the normalized hostname for the Host header and TLS SNI. This avoids a later unchecked hostname resolution in the connect path and keeps DNS-rebinding/TOCTOU exposure bounded to the individual validated attempt.
- DNS, TLS and HTTP use aggregate deadlines, not only per-hop timers. Address fallback is bounded and records failed candidates without unbounded retries. HTTP response bodies are discarded after headers are captured.
- The unauthenticated inspect endpoint only answers `GET` (`HEAD` is refused before admission). It has four in-process inspection slots and a 30-request/60-second process-local fair-use window. Forwarded identity is only honored with `CERTSCOPE_TRUST_PROXY=true` and is read `CERTSCOPE_TRUSTED_PROXY_HOPS` entries from the right of `X-Forwarded-For`; otherwise the conservative direct-client bucket is used. Cross-site and same-site browser requests (by `Sec-Fetch-Site`) are refused before admission. This is not a replacement for access control at a public edge.
- Partial collector failures are typed evidence and return a report where possible; they are not fabricated missing findings and do not receive a score deduction for unavailable evidence.
- API input/policy failures are `400`, no-resolution failures are `422`, capacity/fair-use failures are `429`, and unexpected application failures are generic `500` responses. Unexpected logs contain only an error class and optional code, never the hostname, response body or stack trace.
- The app sets baseline browser security headers: a per-request nonce CSP with `'strict-dynamic'` for scripts, frame denial, `nosniff`, strict referrer policy, permissions policy, COOP and CORP. Styles keep `'unsafe-inline'` because React style attributes cannot carry a nonce; script execution is nonce-only. See [ADR 0004](docs/adr/0004-nonce-csp-dynamic-rendering.md). The app also sends HSTS (`max-age=31536000`). Browsers ignore that header over plain HTTP, so an endpoint on a LAN port keeps working and the policy takes effect once an external TLS terminator serves the app over HTTPS.
- The production container uses a pinned Node Alpine base, Next standalone runtime artifacts, a non-root user, no-new-privileges, dropped capabilities, a read-only filesystem, bounded `/tmp` and resource limits.
- The application has no accounts, database, background workers, shell execution, arbitrary fetch endpoint or AI dependency.

## Header semantics

The HTTP diagnostics evaluate values, not just presence. HSTS requires one valid non-negative `max-age`, optionally quoted, and uses the first of repeated headers; zero is disabled, under one day is weak, and less than one year is short-lived. CSP follows first-directive-wins semantics for duplicates, applies every policy when there are several, uses `default-src` as the fallback for scripts and plugins, and evaluates broad sources by directive: a script `data:` source is materially different from an image `data:` source. A policy that leaves scripts unrestricted is never strong. The parser intentionally reports only reliable posture observations; it is not a full CSP validator. `X-Content-Type-Options` must start with `nosniff`, case-insensitively. Referrer-Policy comma fallback lists use the last browser-recognized policy; unknown fallback tokens do not invalidate an otherwise supported policy. A restrictive CSP `frame-ancestors` policy is accepted as clickjacking protection equivalent to `X-Frame-Options`, while scheme-wide and wildcard sources are weak. The typed aggregate reports healthy controls, attention required or incomplete evidence without turning a partial collector into a missing control. SPF analysis grades the first `all` mechanism, or the one behind `redirect=`. It resolves `include` chains only to count DNS lookups against the limit of ten, and does not judge the policies of included domains. DMARC falls back to the organizational domain through the DNS tree walk of RFC 9989. Malformed certificate validity windows and malformed MX answers are surfaced as evidence-backed warnings; they are not silently treated as healthy.

## Dependencies and release hygiene

`package-lock.json` is authoritative. CI and Docker use `npm ci`, CI runs production-only and full npm audits, the production image is built and scanned for high/critical OS and library vulnerabilities, and a production CycloneDX SBOM is uploaded as a build artifact. Workflow actions are pinned to immutable commit SHAs and the Docker base is pinned to a registry manifest digest. Dependency and base-image updates are deliberate changes followed by the full validation suite.

### Dependency audit gate

CI runs the strict production audit (`npm audit --omit=dev --audit-level=high`) and `scripts/audit-dependencies.mjs`, which fails on any finding at moderate or above in the full dependency graph. The temporary `GHSA-vfj7-8cjw-p6xm` (`braces`) dev-tooling exception recorded on 2026-10-05 was removed on 2026-11-20: Next.js and `eslint-config-next` 16.4.6 no longer resolve the affected release, and Vitest 4.1.12 closes `GHSA-qxg6-89mg-rqv8` and `GHSA-xp26-3454-mjgp`. On 2026-12-24 Next.js 16.5.3 closed the eight advisories published with 16.5.2, and semver 6.3.2 and 7.8.6 cleared the remaining findings. Any future exception must be reviewed and recorded here before it is added to the script.

## Reporting issues

Do not include live credentials, private keys or confidential internal hostnames in a report. Provide a minimal reproduction using public or synthetic targets. Security fixes must preserve the public-address and redirect policy and include an offline regression test.
