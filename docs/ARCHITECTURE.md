# Architecture

```text
Browser -> /api/inspect -> hostname normalization and policy
                         -> DNS A/AAAA + mail-record collectors
                         -> validate every resolved public address
                         -> TLS and HTTP(S) collectors
                              -> direct IP connection with hostname SNI/Host
                              -> bounded, revalidated redirect hops
                         -> normalized evidence + collector metadata
                         -> deterministic diagnostics
                         -> category scores + equal-weighted overall score
                         -> dashboard, JSON and Markdown exports
```

## Boundaries

All probing is server-side. The API accepts a hostname rather than an arbitrary URL. `policy.ts` normalizes lower-case DNS/IDN names and rejects URL/IP input; it validates every A/AAAA answer as public unicast before a connection. Collectors receive validated candidate addresses and connect directly to those addresses while retaining the normalized hostname for TLS SNI and the HTTP Host header.

For DNSSEC, one UDP query for the zone's DS record (EDNS0 DO=1, AD requested) goes to the first system resolver, because c-ares cannot query DS or report AD; only a DS answer (signed) or a clean NODATA (unsigned) is reported, and anything else is unknown (see ADR 0006). All DNS queries of one collection share a single c-ares resolver configured for 1-second attempts with three tries, so a lost UDP packet is retried inside the budget instead of consuming it. DNS runs its record queries (A, AAAA, MX, NS, TXT, DMARC, MTA-STS, TLS-RPT, and CAA for the host and each parent, since CAA is inherited) under one four-second aggregate deadline; a single SPF record is then followed through include/redirect targets, level by level, to count lookups against the RFC 7208 limit of 10 (macro targets mark the count incomplete). A or AAAA can be absent or fail independently; one working family is retained as partial evidence. No usable safe address is a hard resolution error. HTTP and TLS try multiple validated candidates with bounded attempts and total budgets. HTTP has a 15-second budget, TLS an eight-second budget, and DNS a four-second budget. HTTP response bodies are destroyed after headers, and TLS sockets are destroyed after each result or failure.

Each redirect is parsed as a URL, restricted to HTTP(S) and default ports, normalized into a visited set, checked for loops, and resolved and validated before its direct connection. The plain-HTTP probe and the HTTPS redirect chain run concurrently. The HTTP collector resolves each hostname at most once per inspection and starts from the DNS collector's validated answer for the inspected host, so TLS and HTTP observe the same endpoints without repeating lookups. Policy-rejected targets become `http.redirect_blocked` evidence without a request being made. HTTPS-to-HTTP redirects are stopped before the downgraded request and become `http.https_downgrade` evidence. Redirect depth is capped at three.

Redirect `Location` values are retained in raw form only while the next target is validated; returned evidence removes URL userinfo so credentials cannot appear in reports. Certificate validity dates are checked for parseability and chronological order, and MX answer shape is checked before mail posture findings are derived.

## Evidence and scoring

Collectors return normalized evidence and `_meta` status (`ok`, `partial` or `failed`) with safe probe errors. Diagnostics only score observations that exist; collector incompleteness is shown separately. Category scores are clamped after their own negative findings, then the overall score is:

```text
DNS = clamp(100 + DNS finding impacts, 0, 100)
TLS = clamp(100 + TLS finding impacts, 0, 100)
HTTP = clamp(100 + HTTP finding impacts, 0, 100)
average = round((DNS + TLS + HTTP) / 3)
overall = min(average, 49)  if any TLS finding is critical
        = min(average, 79)  if any other finding is critical
        = average           otherwise
```

Thus an HTTP deduction is not subtracted a second time from the global score, while an average can never hide a critical finding: an expired certificate or a refused port 443 is always red, and any other critical finding keeps the score out of the healthy (90+) range. When a cap lowers the score, `score.cap` records the limit and the triggering finding ID and `score.uncapped` keeps the plain average; the UI and Markdown export show both.

A collector failure normally produces no deduction. The exception is an observation rather than missing evidence: when every eligible address actively refuses TCP connections on port 443 (`ECONNREFUSED`, with local IPv6/route failures ignored and no timeouts, resets or handshake errors), TLS reports `refused: true` and `tls.https_unavailable` applies. Stable finding IDs, deterministic severity/impact ordering and evidence pointers keep reports reproducible. Positive findings (`good`, impact 0) explain controls that are already right — trusted certificate, HTTPS redirect, strong HSTS (with preload readiness), restrictive CSP, enforced mail authentication, and SPF `-all` plus DMARC `p=reject` on a zone apex without mail. A unit test requires the demo fixture to equal what the real rules produce for its evidence.

The primary TLS handshake offers ALPN (`h2`, `http/1.1`) and records protocol, cipher, key type/size and the served chain. A second handshake offering only TLS 1.0/1.1 runs in parallel; only a completed legacy handshake is scored, while refusals, alerts and local OpenSSL limits never are. After the first successful TLS handshake the remaining eligible addresses are checked in parallel within the same budget. Another address serving an invalid certificate is a warning (`tls.endpoint_invalid`); different but valid certificates are informational only.

## Presentation and runtime

`app/page.tsx` owns the landing, request state, validated active report, demo and re-inspection states. The address bar is the source of truth for which report is shown (`/?host=…` or `/?demo`, see `lib/inspect/report-location.ts`): reports can be bookmarked and shared as links that re-run a fresh inspection, and back/forward reuses results already fetched in the tab instead of probing again. Nothing is persisted. A running inspection shows elapsed time and can be cancelled, which aborts the request and, through the server-side signal, the collectors. Re-inspecting the same host compares the new report with the previous one by stable finding ID; every report also offers a per-category score breakdown and a paste-ready remediation checklist (`lib/inspect/report-insights.ts`). It promotes a demo/live report only after a structurally valid successful response; an error preserves the prior report and provenance. Its capability, public-boundary and demo-preview content is static product explanation or derived from the deterministic fixture; it does not imply scan history or hidden services. `app/report-view.tsx` lays the report out as a workspace: a summary rail (score, category scores, coverage and collector timings), the main column (score ledger, findings with severity and category lenses, collector summaries and the evidence tabs) and a fixed inspector that shows the selected finding together with the values its evidence pointers resolve to. Every number, count, tone and label in those views is derived once by `lib/inspect/report-model.ts`, so the rail, ledger, lenses and inspector cannot disagree. Keyboard shortcuts (J/K, 1–5, Esc, /, M, P) and the Motion and Presentation switches are client-side preferences only. `app/components/report/` contains focused actions, shared display utilities and structured DNS/TLS/HTTP evidence views; none performs probes or reimplements header policy. `app/api/ready` resolves one fixed public name through the collectors' resolver configuration and returns 503 when DNS is unusable; it is deliberately not the container healthcheck. `app/api/metrics` exposes process-local Prometheus counters (outcomes, collector statuses, a duration histogram) and every completed inspection writes one JSON log line; neither contains hostnames, addresses or finding text. `app/api/health` is a side-effect-free runtime check exposing status, package version and the build revision (supplied at runtime through `CERTSCOPE_BUILD_REVISION`; the image's OCI revision label always carries the deployed commit). The Docker build sets that value from the `BUILD_REVISION` build argument.

`proxy.ts` sets a fresh nonce-based Content-Security-Policy for every page request; the root layout calls `connection()` so pages render per request and Next.js can attach the nonce to its scripts. `next.config.ts` adds the remaining security headers and a no-script CSP for API responses. A unit test runs CertScope's own header analysis against these headers and requires every control to pass.

The inspect route passes `request.signal` into `inspectHost`; DNS resolvers, TLS sockets and HTTP requests listen for it, and a disconnect ends the inspection with a 499 instead of finishing unobserved work.

CSP script sources are evaluated with CSP3 semantics: a nonce or hash makes `'unsafe-inline'` ignored, and `'strict-dynamic'` makes host, scheme and `'self'` allowlists ignored in `script-src`/`script-src-elem`. `default-src` keeps its full source list for the breadth check because it also governs non-script resources.

The HTTP collector also records Permissions-Policy, COOP/COEP/CORP, CSP-Report-Only and Alt-Svc as evidence, and reduces `Set-Cookie` to each cookie's name and Secure/HttpOnly/SameSite flags; cookie values are discarded before they reach the report. `inspectHost` records wall-clock milliseconds per collector.

Header parsing produces typed control posture for HSTS, CSP, `nosniff`, Referrer-Policy and frame protection. Diagnostics and the HTTP evidence view consume that same model, so the aggregate is derived from evaluated controls rather than display text. Missing evidence from a partial collector is represented as unavailable rather than a negative observation.

The production image uses Next.js standalone output. The local start helper stages generated static assets into `.next/standalone`; Docker copies those assets directly into the final non-root runtime image. `package.json` is the version source for the application and health response; deployment supplies the same release version and exact commit as image build metadata.

### Visual identity

The seal is the product's signature: a guilloche, the line work engraved on certificates. `lib/inspect/seal.ts` derives it from the report model, so it cannot disagree with the scores. The hostname decides the weave. DNS, TLS and HTTP are the outer, middle and inner ring; each starts whole and every lost point opens 1/100 of it. A collector without evidence leaves a dotted ring, and a name that has not been inspected has an uninked seal. `app/components/seal.tsx` draws it; it is hidden from assistive technology because every fact in it is also text.

The interface is printed on one light security paper (`--paper` in `app/globals.css`) in three inks at full strength: cobalt for DNS, green for TLS and indigo violet for HTTP (`--ink`). An ink is a plane, not a tint: the open evidence tab, the selected finding and its inspector are solid areas of their collector's ink with white text. Ochre and vermilion are reserved for lost points, incomplete evidence and failures. There are no cards, shadows or rounded corners; position, size and planes of ink carry the structure. Stack Sans Text sets all interface text, Stack Sans Notch the hostname, titles, scores and wordmark, and Geist Mono only evidence values. All three are self-hosted under the OFL. Presentation mode switches to white paper with black text and heavier line work.

## Testing

- **Typed evidence** (`lib/inspect/evidence.ts`): collectors return typed DNS/TLS/HTTP evidence and the rules consume it, with every field optional so partial evidence stays a normal state. Exhaustive field lists are checked against the types at compile time, and a test validates every evidence pointer in every rule against them.
- **Golden scenarios** (`golden.test.ts`): the full pipeline (policy, collectors, rules, score) runs offline against a scripted world through test-only seams on `inspectHost` (healthy, no HTTPS, expired certificate, permissive mail plus legacy TLS). Snapshots make every scoring change a deliberate diff.
- **SSRF end to end**: private and mixed answers, private redirect targets, IP literals, credentials and single-label names are rejected without a single TLS or HTTP connection attempt.
- **Seeded fuzzing** (`fuzz.test.ts`): about 16,000 generated inputs per run, with a fixed seed so CI is reproducible, assert that parsers never throw and never report a posture contradicting what they parsed, that cookie values never reach evidence, and that a critical finding keeps the score below 90.
- **Coverage gate**: `npm run test:coverage` (in CI) enforces thresholds just below the measured baseline for the inspection core and API routes; UI components are covered by Playwright.

