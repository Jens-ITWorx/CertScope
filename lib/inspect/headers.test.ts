import { describe, expect, it } from "vitest";
import { analyzeHeaders, frameProtectionStatus, isNosniff, parseCsp, parseFrameProtection, parseHsts, parseReferrerPolicy, referrerPolicyStatus } from "./headers";

describe("security header parsing", () => {
  it("distinguishes missing, disabled, weak and strong HSTS", () => {
    expect(parseHsts(null).status).toBe("missing");
    expect(parseHsts("max-age=0").status).toBe("disabled");
    expect(parseHsts("max-age=3600").status).toBe("weak");
    expect(parseHsts("max-age=31536000; includeSubDomains; preload")).toMatchObject({
      status: "strong",
      maxAge: 31_536_000,
      includeSubDomains: true,
      preload: true,
    });
    expect(parseHsts("max-age=abc").status).toBe("invalid");
    expect(parseHsts("max-age=10; max-age=20").status).toBe("invalid");
    expect(parseHsts("max-age=31536000; includeSubDomains=true").status).toBe("invalid");
  });

  it("evaluates CSP sources in their effective directive context", () => {
    expect(parseCsp(null).status).toBe("missing");
    expect(parseCsp("default-src *").status).toBe("weak");
    expect(parseCsp("default-src https://*").wildcard).toBe(true);
    expect(parseCsp("default-src https:").wildcard).toBe(true);
    expect(parseCsp("default-src 'self'; script-src 'self' 'unsafe-eval'").unsafeEval).toBe(true);
    expect(parseCsp("default-src 'self'; script-src 'self' 'unsafe-inline'").status).toBe("weak");
    expect(parseCsp("default-src 'self'; script-src data:; object-src 'none'; base-uri 'self'").status).toBe("weak");
    expect(parseCsp("default-src 'self'; img-src data: blob:; object-src 'none'; base-uri 'self'").status).toBe("strong");
    expect(parseCsp("default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'").status).toBe("strong");
  });

  it("applies CSP3 nonce, hash and strict-dynamic semantics to script sources", () => {
    const recommended = parseCsp("script-src 'nonce-R4nd0m' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'");
    expect(recommended).toMatchObject({ status: "strong", unsafeInline: false, wildcard: false });
    expect(recommended.directives["script-src"]).toContain("'nonce-R4nd0m'");
    expect(parseCsp("default-src 'self'; script-src 'self' 'sha256-AbC=' 'unsafe-inline'; object-src 'none'; base-uri 'self'")).toMatchObject({ status: "strong", unsafeInline: false });
    expect(parseCsp("default-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'self'").unsafeInline).toBe(false);
  });

  it("still reports weak script policies that CSP3 does not neutralize", () => {
    expect(parseCsp("script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'")).toMatchObject({ status: "weak", unsafeInline: true });
    expect(parseCsp("script-src 'self' https:; object-src 'none'; base-uri 'none'")).toMatchObject({ status: "weak", wildcard: true });
    expect(parseCsp("script-src 'nonce-abc' 'strict-dynamic' 'unsafe-eval'; object-src 'none'; base-uri 'none'")).toMatchObject({ status: "weak", unsafeEval: true });
    expect(parseCsp("default-src https:; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'").wildcard).toBe(true);
  });

  it("never calls a CSP strong that leaves scripts unrestricted", () => {
    expect(parseCsp("object-src 'none'; base-uri 'none'")).toMatchObject({ status: "weak", reason: expect.stringContaining("neither script-src nor default-src") });
    expect(parseCsp("upgrade-insecure-requests").status).toBe("weak");
    expect(parseCsp("frame-ancestors 'self'").status).toBe("weak");
  });

  it("accepts default-src as the fallback for plugins but not for base-uri", () => {
    expect(parseCsp("default-src 'none'; script-src 'self'; base-uri 'none'").status).toBe("strong");
    expect(parseCsp("default-src 'none'; script-src 'self'; object-src 'self'; base-uri 'none'").reason).toContain("Plugins are not blocked");
    expect(parseCsp("default-src 'none'; script-src 'self'").reason).toContain("base-uri");
    expect(parseCsp("default-src 'self'; script-src 'self'; base-uri 'none'").reason).toContain("Plugins are not blocked");
  });

  it("calls a header without any enforceable directive invalid and drops only malformed parts", () => {
    expect(parseCsp("script-source 'self'").status).toBe("invalid");
    expect(parseCsp("report-uri /csp").status).toBe("invalid");
    expect(parseCsp(";;").status).toBe("invalid");
    expect(parseCsp("default-src 'self'; 1bad x; object-src 'none'; base-uri 'self'")).toMatchObject({ status: "strong", reason: expect.stringContaining("ignore 1 malformed directive.") });
    // A stray quote does not hide that the rest of the policy is wide open.
    expect(parseCsp("default-src *; \"script-src\" 'self'")).toMatchObject({ status: "weak", wildcard: true });
  });

  it("combines repeated CSP headers as browsers do: every policy applies", () => {
    const base = "default-src 'self'; object-src 'none'; base-uri 'self'";
    expect(parseCsp(["default-src *", base])).toMatchObject({ status: "strong", wildcard: false });
    expect(parseCsp(["frame-ancestors 'none'", base])).toMatchObject({ status: "strong", frameAncestors: ["'none'"] });
    expect(parseCsp(["script-src 'unsafe-inline'", "script-src 'self' 'unsafe-inline'"])).toMatchObject({ status: "weak", unsafeInline: true });
    expect(frameProtectionStatus({ "content-security-policy": ["frame-ancestors *", "frame-ancestors 'self'"] })).toBe("strong");
  });

  it("reads quoted and repeated HSTS values as browsers do", () => {
    expect(parseHsts('max-age="31536000"; includeSubDomains')).toMatchObject({ status: "strong", maxAge: 31_536_000 });
    expect(parseHsts('max-age="31536000')).toMatchObject({ status: "invalid" });
    expect(parseHsts(["max-age=31536000", "max-age=0"])).toMatchObject({ status: "strong", maxAge: 31_536_000 });
    expect(parseHsts("max-age=0, max-age=31536000").status).toBe("disabled");
    expect(parseHsts("max-age=31536000, includeSubDomains").status).toBe("invalid");
  });

  it("accepts identical repeated nosniff and X-Frame-Options headers", () => {
    expect(isNosniff("nosniff, nosniff")).toBe(true);
    expect(isNosniff("text/plain, nosniff")).toBe(false);
    expect(frameProtectionStatus({ "x-frame-options": "SAMEORIGIN, SAMEORIGIN" })).toBe("good");
    expect(frameProtectionStatus({ "x-frame-options": ["DENY", "deny"] })).toBe("strong");
    expect(parseFrameProtection({ "x-frame-options": "DENY, SAMEORIGIN" })).toMatchObject({ status: "good", reason: expect.stringContaining("Conflicting") });
  });

  it("keeps only the first duplicate CSP directive as browsers do", () => {
    const csp = parseCsp("default-src 'self'; object-src 'none'; base-uri 'self'; script-src 'self'; script-src 'unsafe-eval'");
    expect(csp.directives["script-src"]).toEqual(["'self'"]);
    expect(csp.duplicates).toEqual(["script-src"]);
    expect(csp.unsafeEval).toBe(false);
    expect(csp.status).toBe("strong");
  });

  it("evaluates value semantics and modern frame protection", () => {
    expect(isNosniff("NoSniff")).toBe(true);
    expect(isNosniff("text/plain")).toBe(false);
    expect(referrerPolicyStatus("strict-origin-when-cross-origin")).toBe("good");
    expect(referrerPolicyStatus("unsafe-url")).toBe("weak");
    expect(referrerPolicyStatus("not-a-policy")).toBe("invalid");
    expect(frameProtectionStatus({ "content-security-policy": "default-src 'self'; frame-ancestors 'none'" })).toBe("strong");
    expect(frameProtectionStatus({ "x-frame-options": "SAMEORIGIN" })).toBe("good");
    expect(frameProtectionStatus({ "x-frame-options": "ALLOW-FROM https://example.com" })).toBe("invalid");
    expect(frameProtectionStatus({})).toBe("missing");
  });

  it("uses the last recognized Referrer-Policy fallback value", () => {
    expect(parseReferrerPolicy("no-referrer, strict-origin-when-cross-origin")).toMatchObject({ effective: "strict-origin-when-cross-origin", status: "good" });
    expect(parseReferrerPolicy("future-policy, no-referrer")).toMatchObject({ effective: "no-referrer", status: "strong" });
    expect(parseReferrerPolicy("strict-origin, future-policy")).toMatchObject({ effective: "strict-origin", status: "good" });
    expect(parseReferrerPolicy("  unsafe-url , unknown  ")).toMatchObject({ effective: "unsafe-url", status: "weak" });
    expect(parseReferrerPolicy("future-policy")).toMatchObject({ effective: null, status: "invalid" });
  });

  it("distinguishes broad and restrictive frame-ancestor policies", () => {
    expect(parseFrameProtection({ "content-security-policy": "frame-ancestors 'self'" }).status).toBe("strong");
    expect(parseFrameProtection({ "content-security-policy": "frame-ancestors https://portal.example" }).status).toBe("good");
    expect(parseFrameProtection({ "content-security-policy": "frame-ancestors https:" }).status).toBe("weak");
    expect(parseFrameProtection({ "content-security-policy": "frame-ancestors *" }).status).toBe("weak");
    expect(parseFrameProtection({ "content-security-policy": "frame-ancestors 'none' https://portal.example" }).status).toBe("invalid");
  });

  it("returns a complete normalized posture object", () => {
    const posture = analyzeHeaders({
      "strict-transport-security": "max-age=31536000",
      "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
    });
    expect(posture.hsts.status).toBe("strong");
    expect(posture.csp.status).toBe("strong");
    expect(posture.nosniff.status).toBe("strong");
    expect(posture.frameProtection.status).toBe("strong");
    expect(posture.aggregate).toMatchObject({ healthy: 5, attention: 0, label: "5 / 5 controls healthy" });
  });
});
