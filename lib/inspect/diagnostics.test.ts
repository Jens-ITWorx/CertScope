import { describe, expect, it } from "vitest";
import { DIAGNOSTIC_RULES, evaluateDiagnostics } from "./diagnostics";
import type { CookieFlags } from "./http";

const okMeta: Record<string, unknown> = { status: "ok", errors: [] };
const baseDns: Record<string, unknown> = { mx: [], spf: [], dmarc: [], _meta: okMeta };
const baseTls: Record<string, unknown> = { authorized: true, hostnameValid: true, daysRemaining: 90, _meta: okMeta };
const secureHeaders: Record<string, string> = {
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-frame-options": "DENY",
};
const baseHttp: Record<string, unknown> = { http: { status: 301 }, httpRedirectsToHttps: true, httpsChain: [{ status: 200, headers: secureHeaders }], _meta: okMeta };

function ids(dns: Record<string, unknown> = baseDns, tls: Record<string, unknown> = baseTls, http: Record<string, unknown> = baseHttp) {
  return problems(evaluateDiagnostics(dns, tls, http)).map((finding) => finding.id);
}

/** Problem lists exclude positive ("good") findings, which never affect the score. */
function problems(findings: ReturnType<typeof evaluateDiagnostics>) {
  return findings.filter((finding) => finding.severity !== "good");
}

describe("diagnostics", () => {
  it("has unique stable rule identifiers", () => {
    const ids = DIAGNOSTIC_RULES.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("finds mail and HTTP posture gaps deterministically", () => {
    const found = ids(
      { mx: [{ exchange: "mail.example.com" }], spf: [], dmarc: [], _meta: okMeta },
      baseTls,
      { http: { status: 200 }, httpRedirectsToHttps: false, httpsChain: [{ status: 200, headers: { "strict-transport-security": null, "content-security-policy": null, "x-content-type-options": null } }], _meta: okMeta },
    );
    expect(found).toEqual([
      "http.hsts_missing",
      "http.csp_missing",
      "http.redirect",
      "dns.dmarc_missing",
      "dns.spf_missing",
      "http.frame_protection",
      "http.nosniff_missing",
      "http.referrer_policy_missing",
    ]);
  });

  it("keeps partial collectors informational and does not deduct missing evidence", () => {
    const findings = evaluateDiagnostics(
      { mx: [{ exchange: "mail.example.com" }], spf: [], dmarc: [], _meta: { status: "partial", errors: [{ probe: "TXT", message: "timeout" }, { probe: "DMARC", message: "timeout" }] } },
      { authorized: true, hostnameValid: true, daysRemaining: 90, _meta: okMeta },
      { http: { error: "timeout" }, httpRedirectsToHttps: false, httpsChain: [{ error: "timeout" }], _meta: { status: "partial", errors: [{ probe: "HTTPS", message: "timeout" }] } },
    );
    expect(problems(findings).map((finding) => finding.id)).toEqual(["collector.dns_partial", "collector.http_partial"]);
    expect(findings.every((finding) => finding.scoreImpact === 0)).toBe(true);
  });

  it("treats a refused port 443 as an observed critical finding, not missing evidence", () => {
    const findings = evaluateDiagnostics(
      baseDns,
      { error: "Every resolved address refused connections on port 443.", refused: true, attempts: [], _meta: { status: "failed", errors: [{ probe: "TLS", message: "refused" }] } },
      { http: { status: 200 }, httpRedirectsToHttps: false, httpsChain: [{ error: "HTTP request failed for all resolved addresses." }], _meta: { status: "partial", errors: [{ probe: "HTTPS", message: "failed" }] } },
    );
    const found = findings.map((finding) => finding.id);
    expect(found).toContain("tls.https_unavailable");
    expect(found).not.toContain("collector.tls_partial");
    expect(findings.find((finding) => finding.id === "tls.https_unavailable")).toMatchObject({ severity: "critical", category: "tls" });
  });

  it("keeps an inconclusive TLS failure informational", () => {
    const found = ids(baseDns, { error: "TLS probe deadline exhausted.", refused: false, attempts: [], _meta: { status: "failed", errors: [{ probe: "TLS", message: "timeout" }] } }, baseHttp);
    expect(found).toEqual(["collector.tls_partial"]);
  });

  it("scores observed certificate issues while missing endpoint coverage stays informational", () => {
    const partial = { status: "partial", errors: [{ probe: "TLS", message: "A second endpoint was unreachable." }] };
    const findings = evaluateDiagnostics(baseDns, { ...baseTls, _meta: partial }, baseHttp);
    expect(findings).toContainEqual(expect.objectContaining({ id: "collector.tls_partial", scoreImpact: 0 }));
    expect(findings).toContainEqual(expect.objectContaining({ id: "tls.trusted", scoreImpact: 0 }));
    expect(findings.filter((finding) => finding.category === "tls").every((finding) => finding.scoreImpact === 0)).toBe(true);
    expect(ids(baseDns, { ...baseTls, _meta: partial, validityDatesValid: false }, baseHttp)).toContain("tls.validity_dates");
  });

  it("does not score headers when the HTTPS chain has no terminal response", () => {
    expect(ids(baseDns, baseTls, { http: { status: 301 }, httpRedirectsToHttps: true, httpsChain: [{ status: 302, location: "/next", headers: {} }, { url: "/next", error: "redirect failed" }], _meta: { status: "partial", errors: [{ probe: "HTTPS", message: "redirect failed" }] } })).toEqual(["collector.http_partial"]);
  });

  it("deduplicates the generic TLS verification penalty when specific causes exist", () => {
    const found = ids(baseDns, { authorized: false, authorizationError: "CERT_HAS_EXPIRED", hostnameValid: false, hostnameError: "hostname mismatch", daysRemaining: -2, _meta: okMeta }, baseHttp);
    expect(found).toContain("tls.expired");
    expect(found).toContain("tls.hostname");
    expect(found).not.toContain("tls.verification");
  });

  it("reports an untrusted issuer when no more specific TLS cause is present", () => {
    expect(ids(baseDns, { authorized: false, authorizationError: "UNABLE_TO_VERIFY_LEAF_SIGNATURE", hostnameValid: true, daysRemaining: 90, _meta: okMeta }, baseHttp)).toContain("tls.verification");
  });

  it("reports an expired chain certificate even though the leaf is still valid", () => {
    for (const daysRemaining of [79, null]) {
      const finding = evaluateDiagnostics(baseDns, { authorized: false, authorizationError: "CERT_HAS_EXPIRED", hostnameValid: true, validityDatesValid: true, daysRemaining, _meta: okMeta }, baseHttp)
        .find((item) => item.id === "tls.verification");
      expect(finding).toMatchObject({ severity: "critical", scoreImpact: -30 });
    }
  });

  it("never leaves an untrusted certificate without a critical finding", () => {
    for (const authorizationError of ["CERT_HAS_EXPIRED", "UNABLE_TO_VERIFY_LEAF_SIGNATURE", "SELF_SIGNED_CERT_IN_CHAIN", null])
      for (const hostnameValid of [true, false, undefined])
        for (const validityDatesValid of [true, false, undefined])
          for (const notYetValid of [true, false, null])
            for (const daysRemaining of [-3, 0, 10, 20, 90, null]) {
              const evidence = { authorized: false, authorizationError, hostnameValid, validityDatesValid, notYetValid, daysRemaining, _meta: okMeta };
              const critical = evaluateDiagnostics(baseDns, evidence, baseHttp).filter((finding) => finding.category === "tls" && finding.severity === "critical");
              expect(critical.length, JSON.stringify(evidence)).toBeGreaterThan(0);
            }
  });

  it("reports malformed certificate validity dates without adding generic trust noise", () => {
    const found = ids(baseDns, { authorized: false, authorizationError: "CERT_INVALID", hostnameValid: true, validityDatesValid: false, _meta: okMeta }, baseHttp);
    expect(found).toContain("tls.validity_dates");
    expect(found).not.toContain("tls.verification");
  });

  it("does not score expiry states from an incoherent certificate window", () => {
    const found = ids(baseDns, {
      authorized: true,
      hostnameValid: true,
      validFrom: "Jul 02 00:00:00 2026 GMT",
      validTo: "Jul 01 00:00:00 2026 GMT",
      validityDatesValid: false,
      notYetValid: true,
      daysRemaining: -1,
      _meta: okMeta,
    }, baseHttp);
    expect(found).toContain("tls.validity_dates");
    expect(found).not.toContain("tls.expired");
    expect(found).not.toContain("tls.not_yet_valid");
    expect(found).not.toContain("tls.expiry_critical");
    expect(found).not.toContain("tls.expiry_warning");
  });

  it("reports HTTPS downgrades and loops as findings", () => {
    const downgrade = ids(baseDns, baseTls, { ...baseHttp, httpsDowngrade: true, httpsChain: [{ status: 302, location: "http://example.com/", headers: secureHeaders }, { error: "HTTPS redirect downgrade is not allowed.", code: "HTTPS_DOWNGRADE" }], _meta: { status: "partial", errors: [{ probe: "HTTPS", message: "downgrade" }] } });
    expect(downgrade).toContain("http.https_downgrade");
    const loop = ids(baseDns, baseTls, { ...baseHttp, httpsChain: [{ status: 302, location: "/", headers: secureHeaders }, { error: "Redirect loop detected.", code: "REDIRECT_LOOP" }], _meta: { status: "partial", errors: [{ probe: "HTTPS", message: "loop" }] } });
    expect(loop).toContain("http.redirect_loop");
  });

  it("surfaces redirects rejected by the target policy", () => {
    expect(ids(baseDns, baseTls, {
      ...baseHttp,
      httpsChain: [{ status: 302, location: "http://127.0.0.1/", headers: secureHeaders }, { code: "REDIRECT_TARGET_BLOCKED", error: "Target rejected" }],
      _meta: { status: "partial", errors: [{ probe: "HTTPS", message: "target blocked" }] },
    })).toContain("http.redirect_blocked");
  });

  it("classifies terminal HTTP status without using a green status", () => {
    expect(ids(baseDns, baseTls, { ...baseHttp, httpsChain: [{ status: 404, headers: secureHeaders }] })).toContain("http.terminal_client_error");
    expect(ids(baseDns, baseTls, { ...baseHttp, httpsChain: [{ status: 503, headers: secureHeaders }] })).toContain("http.terminal_server_error");
  });

  it("evaluates HSTS, CSP and nosniff values rather than presence alone", () => {
    const findings = ids(baseDns, baseTls, { ...baseHttp, httpsChain: [{ status: 200, headers: { ...secureHeaders, "strict-transport-security": "max-age=0", "content-security-policy": "default-src * 'unsafe-eval'", "x-content-type-options": "text/plain" } }] });
    expect(findings).toContain("http.hsts_disabled");
    expect(findings).toContain("http.csp_weak");
    expect(findings).toContain("http.nosniff_invalid");
  });

  it("reports a CSP that browsers cannot enforce, also when the rest of the headers is fine", () => {
    const withCsp = (csp: string) => evaluateDiagnostics(baseDns, baseTls, { ...baseHttp, httpsChain: [{ status: 200, headers: { ...secureHeaders, "content-security-policy": csp } }] });
    expect(withCsp("script-source 'self'").find((finding) => finding.id === "http.csp_invalid")).toMatchObject({ severity: "warning", scoreImpact: -6 });
    expect(withCsp("default-src *; 'self'").map((finding) => finding.id)).toContain("http.csp_weak");
    expect(withCsp("object-src 'none'; base-uri 'none'").map((finding) => finding.id)).not.toContain("http.csp_strong");
  });

  it("deducts an unusable HSTS header once", () => {
    const findings = evaluateDiagnostics(baseDns, baseTls, { ...baseHttp, httpsChain: [{ status: 200, headers: { ...secureHeaders, "strict-transport-security": "max-age=abc" } }] });
    expect(findings.filter((finding) => finding.id.startsWith("http.hsts_") && finding.scoreImpact < 0)).toHaveLength(1);
  });

  it("does not require mail authentication for an explicit null MX", () => {
    const findings = ids({ mx: [{ exchange: ".", priority: 0 }], spf: [], dmarc: [], _meta: okMeta }, baseTls, baseHttp);
    expect(findings).not.toContain("dns.spf_missing");
    expect(findings).not.toContain("dns.dmarc_missing");
  });

  it("reports multiple SPF records as a distinct configuration error", () => {
    expect(ids({ mx: [{ exchange: "mail.example.com" }], spf: ["v=spf1 -all", "v=spf1 ~all"], dmarc: [], _meta: okMeta }, baseTls, baseHttp)).toContain("dns.spf_multiple");
  });

  it("reports malformed MX answers while preserving null-MX semantics", () => {
    expect(ids({ mx: [{ exchange: "", priority: 10 }], spf: [], dmarc: [], _meta: okMeta }, baseTls, baseHttp)).toContain("dns.mx_invalid");
    expect(ids({ mx: [{ exchange: "", priority: 0 }], spf: [], dmarc: [], _meta: okMeta }, baseTls, baseHttp)).not.toContain("dns.mx_invalid");
    expect(ids({ mx: [{ exchange: ".", priority: 0 }], spf: [], dmarc: [], _meta: okMeta }, baseTls, baseHttp)).not.toContain("dns.mx_invalid");
  });

  it("recognizes DMARC pct=0 as non-enforcing without mislabeling the record invalid", () => {
    const findings = ids({ mx: [{ exchange: "mail.example.com" }], spf: ["v=spf1 -all"], dmarc: ["v=DMARC1; p=reject; pct=0"], _meta: okMeta }, baseTls, baseHttp);
    expect(findings).toContain("dns.dmarc_monitor");
    expect(findings).not.toContain("dns.dmarc_invalid");
  });

  describe("positive findings", () => {
    const goods = (dns = baseDns, tls = baseTls, http = baseHttp) =>
      evaluateDiagnostics(dns, tls, http).filter((finding) => finding.severity === "good");

    it("explains healthy controls without changing the score", () => {
      const found = goods(baseDns, { ...baseTls, protocol: "TLSv1.3" }, baseHttp);
      expect(found.map((finding) => finding.id)).toEqual(expect.arrayContaining(["tls.trusted", "http.https_redirect", "http.hsts_strong", "http.csp_strong"]));
      expect(found.every((finding) => finding.scoreImpact === 0 && !finding.remediation)).toBe(true);
      expect(found.find((finding) => finding.id === "tls.trusted")?.summary).toContain("90 days");
    });

    it("marks HSTS preload readiness from the parsed directives", () => {
      const preload = { ...baseHttp, httpsChain: [{ status: 200, headers: { ...secureHeaders, "strict-transport-security": "max-age=63072000; includeSubDomains; preload" } }] };
      expect(goods(baseDns, baseTls, preload).find((finding) => finding.id === "http.hsts_strong")?.title).toBe("HSTS is strong and preload-ready");
      expect(goods().find((finding) => finding.id === "http.hsts_strong")?.title).toBe("HSTS is strong");
    });

    it("does not praise certificates close to expiry or unverified", () => {
      expect(goods(baseDns, { ...baseTls, daysRemaining: 20 }).map((finding) => finding.id)).not.toContain("tls.trusted");
      expect(goods(baseDns, { ...baseTls, authorized: false }).map((finding) => finding.id)).not.toContain("tls.trusted");
    });

    it("judges expiry by the certificate's own lifetime", () => {
      const cert = (lifetimeDays: number, daysRemaining: number) => ({ ...baseTls, validityDatesValid: true, daysRemaining, validFrom: new Date(Date.UTC(2026, 0, 1)).toUTCString(), validTo: new Date(Date.UTC(2026, 0, 1 + lifetimeDays)).toUTCString() });
      // A freshly issued 6-day certificate is healthy; a year-long one with 6 days left is not.
      expect(ids(baseDns, cert(6, 5)).filter((id) => id.startsWith("tls."))).toEqual([]);
      expect(goods(baseDns, cert(6, 5)).map((finding) => finding.id)).toContain("tls.trusted");
      expect(ids(baseDns, cert(365, 6))).toContain("tls.expiry_critical");
      expect(ids(baseDns, cert(47, 20))).not.toContain("tls.expiry_warning");
      const overdue = evaluateDiagnostics(baseDns, cert(47, 10), baseHttp).find((finding) => finding.id === "tls.expiry_warning");
      expect(overdue).toMatchObject({ severity: "warning", scoreImpact: -8, summary: expect.stringContaining("10 day(s) of the certificate's 47-day lifetime remain") });
    });

    it("recognizes enforced mail authentication", () => {
      const dns = { mx: [{ exchange: "mail.example.com", priority: 10 }], spf: ["v=spf1 include:_spf.example.com -all"], dmarc: ["v=DMARC1; p=reject"], dmarcPosture: { status: "reject" }, _meta: okMeta };
      expect(goods(dns).map((finding) => finding.id)).toContain("dns.mail_auth_enforced");
    });

    it("counts an inherited DMARC policy as protection instead of a missing record", () => {
      const inherited = { status: "reject", policy: "reject", subdomainPolicy: "reject", domain: "example.com", inherited: true };
      const dns = { mx: [{ exchange: "mail.example.com", priority: 10 }], spf: ["v=spf1 -all"], dmarc: [], dmarcPosture: inherited, _meta: okMeta };
      expect(ids(dns)).not.toContain("dns.dmarc_missing");
      expect(goods(dns).find((finding) => finding.id === "dns.mail_auth_enforced")?.summary).toContain("inherited from example.com");
    });

    it("mentions an inherited monitor-only policy only for hosts that receive mail", () => {
      const dmarcPosture = { status: "monitor", policy: "none", subdomainPolicy: "none", domain: "example.com", inherited: true, reason: "p=none monitors failures without enforcement." };
      expect(ids({ ...baseDns, dmarcPosture })).not.toContain("dns.dmarc_monitor");
      expect(ids({ ...baseDns, mx: [{ exchange: "mail.example.com", priority: 10 }], dmarcPosture })).toContain("dns.dmarc_monitor");
    });

    it("points out that sp=none leaves subdomains open", () => {
      const dns = { ...baseDns, ns: ["ns1.example.net"], spf: ["v=spf1 -all"], dmarc: ["v=DMARC1; p=reject; sp=none"] };
      expect(evaluateDiagnostics(dns, baseTls, baseHttp).find((finding) => finding.id === "dns.dmarc_subdomains")).toMatchObject({ severity: "info", scoreImpact: 0 });
      expect(goods(dns).map((finding) => finding.id)).not.toContain("dns.no_mail_spoofing");
      expect(ids({ ...dns, dmarc: ["v=DMARC1; p=reject"] })).not.toContain("dns.dmarc_subdomains");
    });
  });

  describe("aliases", () => {
    const target = { mx: [{ exchange: "mail.target.example", priority: 10 }], ns: ["ns1.target.example"], spf: ["v=spf1 +all", "v=spf1 -all"], dmarc: [], dnssec: { status: "unsigned" }, _meta: okMeta };
    const dnsIds = (dns: Record<string, unknown>) => ids(dns).filter((id) => id.startsWith("dns."));

    it("does not judge a CNAME by the mail and zone records of its target", () => {
      expect(dnsIds(target)).toEqual(expect.arrayContaining(["dns.dmarc_missing", "dns.spf_multiple", "dns.dnssec_unsigned"]));
      expect(dnsIds({ ...target, cname: ["target.example"] })).toEqual([]);
    });

    it("stays silent when the alias lookup itself failed", () => {
      expect(dnsIds({ ...target, _meta: { status: "partial", errors: [{ probe: "CNAME", message: "timeout" }] } })).toEqual([]);
    });
  });

  describe("non-mail domain spoofing", () => {
    const apex = { mx: [], ns: ["ns1.example.net"], spf: [], dmarc: [], dmarcPosture: { status: "missing" }, _meta: okMeta };
    const finding = (dns: Record<string, unknown>) => evaluateDiagnostics(dns, baseTls, baseHttp).find((item) => item.id === "dns.no_mail_spoofing");

    it("advises SPF -all and DMARC reject at a zone apex without mail", () => {
      expect(finding(apex)).toMatchObject({ severity: "info", scoreImpact: 0, remediation: expect.stringContaining("v=spf1 -all") });
    });

    it("confirms protection when both records reject", () => {
      expect(finding({ ...apex, spf: ["v=spf1 -all"], dmarcPosture: { status: "reject" } })).toMatchObject({ severity: "good" });
    });

    it("stays silent for subdomains, mail domains and failed probes", () => {
      expect(finding({ ...apex, ns: [] })).toBeUndefined();
      expect(finding({ ...apex, mx: [{ exchange: "mail.example.com", priority: 10 }] })).toBeUndefined();
      expect(finding({ ...apex, _meta: { status: "partial", errors: [{ probe: "TXT", message: "timeout" }] } })).toBeUndefined();
    });
  });
});

describe("certificate consistency rules", () => {
  const dns = { mx: [], spf: [], dmarc: [], _meta: { status: "ok", errors: [] } };
  const http = { http: { status: 301 }, httpRedirectsToHttps: true, httpsChain: [{ status: 200, headers: {} }], _meta: { status: "ok", errors: [] } };
  const tls = { authorized: true, hostnameValid: true, daysRemaining: 90, address: "1.1.1.1", _meta: { status: "ok", errors: [] } };
  const find = (extra: Record<string, unknown>) => evaluateDiagnostics(dns, { ...tls, ...extra }, http);

  it("deducts when another address serves an invalid certificate", () => {
    const finding = find({ endpointsCompared: 3, certificatesIdentical: false, invalidEndpoints: ["3.3.3.3: expired"] }).find((item) => item.id === "tls.endpoint_invalid");
    expect(finding).toMatchObject({ severity: "warning", scoreImpact: -15 });
    expect(finding?.summary).toContain("3.3.3.3: expired");
  });

  it("does not double-report the primary endpoint's own problem", () => {
    expect(find({ endpointsCompared: 2, invalidEndpoints: ["1.1.1.1: hostname mismatch"] }).map((item) => item.id)).not.toContain("tls.endpoint_invalid");
  });

  it("only informs when all certificates are valid but differ", () => {
    const findings = find({ endpointsCompared: 2, certificatesIdentical: false, invalidEndpoints: [] });
    expect(findings.find((item) => item.id === "tls.endpoint_certificates_differ")).toMatchObject({ severity: "info", scoreImpact: 0 });
    expect(findings.map((item) => item.id)).not.toContain("tls.endpoint_invalid");
  });
});

describe("transport, key, CAA, SPF-limit, MTA-STS and cookie rules", () => {
  const ok = { status: "ok", errors: [] };
  const mailDns = { mx: [{ exchange: "mx.example.com", priority: 10 }], spf: [], dmarc: [], mtaSts: [], tlsRpt: [], _meta: ok };
  const tls = { authorized: true, hostnameValid: true, daysRemaining: 90, address: "1.1.1.1", _meta: ok };
  const httpWith = (cookies: Array<Partial<CookieFlags>>) => ({ http: { status: 301 }, httpRedirectsToHttps: true, httpsChain: [{ status: 200, headers: {}, cookies }], _meta: ok });
  const http = httpWith([]);
  const byId = (findings: ReturnType<typeof evaluateDiagnostics>, id: string) => findings.find((finding) => finding.id === id);

  it("deducts for an accepted legacy handshake and praises modern-only transport", () => {
    expect(byId(evaluateDiagnostics(mailDns, { ...tls, legacyProtocols: { status: "accepted", protocol: "TLSv1" } }, http), "tls.legacy_protocol")).toMatchObject({ scoreImpact: -10 });
    const modern = evaluateDiagnostics(mailDns, { ...tls, protocol: "TLSv1.3", alpn: "h2", legacyProtocols: { status: "not-accepted", protocol: null } }, http);
    expect(byId(modern, "tls.legacy_protocol")).toBeUndefined();
    expect(byId(modern, "tls.modern_transport")?.summary).toContain("HTTP/2");
    expect(byId(evaluateDiagnostics(mailDns, { ...tls, legacyProtocols: { status: "unknown", protocol: null } }, http), "tls.legacy_protocol")).toBeUndefined();
  });

  it("flags small RSA and EC keys only", () => {
    expect(byId(evaluateDiagnostics(mailDns, { ...tls, key: { type: "RSA", bits: 1024, curve: null } }, http), "tls.weak_key")).toMatchObject({ scoreImpact: -10 });
    expect(byId(evaluateDiagnostics(mailDns, { ...tls, key: { type: "EC", bits: 256, curve: "prime256v1" } }, http), "tls.weak_key")).toBeUndefined();
    expect(byId(evaluateDiagnostics(mailDns, { ...tls, key: { type: "RSA", bits: 2048, curve: null } }, http), "tls.weak_key")).toBeUndefined();
  });

  it("reports CAA absence as information and presence as passed", () => {
    expect(byId(evaluateDiagnostics({ ...mailDns, caa: { status: "absent", issue: [] } }, tls, http), "dns.caa_missing")).toMatchObject({ severity: "info", scoreImpact: 0 });
    expect(byId(evaluateDiagnostics({ ...mailDns, caa: { status: "present", domain: "example.com", issue: ["letsencrypt.org"] } }, tls, http), "dns.caa_present")?.summary).toContain("letsencrypt.org");
    expect(byId(evaluateDiagnostics({ ...mailDns, caa: { status: "unknown", issue: [] } }, tls, http), "dns.caa_missing")).toBeUndefined();
  });

  it("reads what a CAA policy actually permits", () => {
    const caa = (issue: string[]) => evaluateDiagnostics({ ...mailDns, caa: { status: "present", domain: "example.com", issue } }, tls, http);
    expect(byId(caa([";"]), "dns.caa_present")?.summary).toContain("No public CA may issue");
    expect(byId(caa([";", "letsencrypt.org; accounturi=https://x"]), "dns.caa_present")?.summary).toContain("Only letsencrypt.org");
    // Only iodef or issuewild records: any CA may still issue for the host.
    expect(byId(caa([]), "dns.caa_present")).toBeUndefined();
    expect(byId(caa([]), "dns.caa_missing")?.summary).toContain("no issue property");
  });

  it("deducts only when the SPF lookup limit is demonstrably exceeded", () => {
    expect(byId(evaluateDiagnostics({ ...mailDns, spfLookups: { count: 12, exceeded: true, complete: true } }, tls, http), "dns.spf_lookup_limit")).toMatchObject({ scoreImpact: -6 });
    expect(byId(evaluateDiagnostics({ ...mailDns, spfLookups: { count: 4, exceeded: false, complete: false } }, tls, http), "dns.spf_lookup_limit")).toBeUndefined();
  });

  it("suggests MTA-STS for mail domains unless the probe failed", () => {
    expect(byId(evaluateDiagnostics(mailDns, tls, http), "dns.mta_sts_missing")).toMatchObject({ severity: "info" });
    expect(byId(evaluateDiagnostics({ ...mailDns, mtaSts: ["v=STSv1; id=1"] }, tls, http), "dns.mta_sts_missing")).toBeUndefined();
    expect(byId(evaluateDiagnostics({ ...mailDns, _meta: { status: "partial", errors: [{ probe: "MTA-STS", message: "timeout" }] } }, tls, http), "dns.mta_sts_missing")).toBeUndefined();
  });

  it("deducts for cookies without Secure and informs about missing HttpOnly/SameSite", () => {
    const findings = evaluateDiagnostics(mailDns, tls, httpWith([{ name: "session", secure: false, httpOnly: true, sameSite: "lax" }, { name: "pref", secure: true, httpOnly: false, sameSite: null }]));
    expect(byId(findings, "http.cookie_insecure")).toMatchObject({ scoreImpact: -3, summary: expect.stringContaining("session") });
    expect(byId(findings, "http.cookie_flags")).toMatchObject({ scoreImpact: 0, summary: expect.stringContaining("pref") });
    expect(byId(evaluateDiagnostics(mailDns, tls, httpWith([{ name: "s", secure: true, httpOnly: true, sameSite: "strict" }])), "http.cookie_insecure")).toBeUndefined();
  });
});

describe("DNSSEC and IPv6 rules", () => {
  const ok = { status: "ok", errors: [] };
  const tls = { authorized: true, hostnameValid: true, daysRemaining: 90, address: "93.184.215.14", _meta: ok };
  const http = { http: { status: 301 }, httpRedirectsToHttps: true, httpsChain: [{ status: 200, headers: {} }], _meta: ok };
  const ids = (dns: Record<string, unknown>, tlsEvidence: Record<string, unknown> = tls) => evaluateDiagnostics(dns, tlsEvidence, http).map((finding) => finding.id);

  it("reports DNSSEC only at a zone apex and never when unknown", () => {
    const apex = { mx: [], ns: ["ns1.example.net"], _meta: ok };
    expect(ids({ ...apex, dnssec: { status: "unsigned", dsRecords: 0, validated: false } })).toContain("dns.dnssec_unsigned");
    expect(ids({ ...apex, dnssec: { status: "signed", dsRecords: 2, validated: true } })).toContain("dns.dnssec_signed");
    expect(ids({ ...apex, dnssec: { status: "unknown", dsRecords: 0, validated: null } }).filter((id) => id.startsWith("dns.dnssec"))).toEqual([]);
    expect(ids({ ...apex, ns: [], dnssec: { status: "unsigned", dsRecords: 0, validated: false } })).not.toContain("dns.dnssec_unsigned");
  });

  it("informs only when an IPv6 address actively refuses while TLS succeeded", () => {
    const dns = { mx: [], _meta: ok };
    const endpoints = (code: string) => [{ address: "93.184.215.14", fingerprint256: "AA", valid: true, problem: null }, { address: "2606:2800:21f::1", error: "TLS probe failed (" + code + ").", code }];
    expect(ids(dns, { ...tls, _meta: { status: "partial", errors: [] }, endpoints: endpoints("ECONNREFUSED") })).toContain("tls.ipv6_refused");
    expect(ids(dns, { ...tls, endpoints: endpoints("ENETUNREACH") })).not.toContain("tls.ipv6_refused");
    expect(ids(dns, { ...tls, endpoints: endpoints("ETIMEDOUT") })).not.toContain("tls.ipv6_refused");
  });
});
