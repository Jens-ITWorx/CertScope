import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { analyzeHeaders, parseCsp } from "@/lib/inspect/headers";
import { config, contentSecurityPolicy, proxy } from "@/proxy";
import nextConfig from "../next.config";

async function configuredHeaders(path: string) {
  const rules = await nextConfig.headers();
  const matching = rules.filter((rule) => new RegExp("^" + rule.source.replace("(.*)", ".*") + "$").test(path));
  return Object.fromEntries(matching.flatMap((rule) => rule.headers).map((header) => [header.key.toLowerCase(), header.value]));
}

describe("CertScope's own security headers", () => {
  it("serves a page CSP that CertScope itself grades as strong", () => {
    const csp = parseCsp(contentSecurityPolicy("dGVzdA==", false));
    expect(csp).toMatchObject({ status: "strong", unsafeInline: false, unsafeEval: false, wildcard: false });
  });

  it("generates a fresh nonce per request on both the request and response", () => {
    const first = proxy(new NextRequest("http://localhost/"));
    const second = proxy(new NextRequest("http://localhost/"));
    const policy = first.headers.get("content-security-policy") ?? "";
    expect(policy).toMatch(/'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'/);
    expect(policy).not.toBe(second.headers.get("content-security-policy"));
    expect(first.headers.get("x-middleware-request-content-security-policy")).toBe(policy);
  });

  it("applies the page policy to every page request, whatever headers it carries", () => {
    expect(config.matcher.every((matcher) => typeof matcher === "string")).toBe(true);
    const matches = (path: string) => config.matcher.some((source) => new RegExp("^" + source + "$").test(path));
    expect(matches("/")).toBe(true);
    expect(matches("/unknown-page")).toBe(true);
    expect(matches("/_next/static/chunk.js")).toBe(false);
    expect(matches("/api/inspect")).toBe(false);
  });

  it("passes every header control CertScope evaluates", async () => {
    const headers: Record<string, string> = { ...(await configuredHeaders("/")), "content-security-policy": contentSecurityPolicy("dGVzdA==", false) };
    const posture = analyzeHeaders(headers);
    expect(posture.controls.map((control) => [control.id, control.status])).toEqual([
      ["hsts", "strong"],
      ["csp", "strong"],
      ["nosniff", "strong"],
      ["referrer-policy", "good"],
      ["frame-protection", "strong"],
    ]);
    expect(headers["cross-origin-opener-policy"]).toBe("same-origin");
  });

  it("locks API responses to a no-script fallback policy", async () => {
    expect((await configuredHeaders("/api/inspect"))["content-security-policy"]).toBe("default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  });
});
