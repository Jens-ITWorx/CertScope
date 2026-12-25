import { describe, expect, it } from "vitest";
import { countSpfLookups, parseDmarcRecord, summarizeSpf, SPF_LOOKUP_LIMIT } from "./dns";
import { analyzeHeaders, parseCsp, parseHsts, parseReferrerPolicy } from "./headers";
import { hostFromUserInput } from "./host-input";
import { cookieFlags } from "./http";
import { InspectionInputError, normalizeHost } from "./policy";
import { score } from "./score";
import type { Finding } from "./types";

/**
 * Seeded property tests: thousands of generated inputs per parser, identical
 * on every run (fixed seed), asserting the parsers never throw and never
 * report a posture that contradicts what they parsed. No dependency needed.
 */
function prng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const RUNS = 2_000;

function generator(seed: number) {
  const random = prng(seed);
  const pick = <T,>(items: readonly T[]) => items[Math.floor(random() * items.length)];
  const int = (max: number) => Math.floor(random() * max);
  const list = <T,>(make: () => T, max: number) => Array.from({ length: int(max) }, make);
  return { random, pick, int, list };
}

const CSP_TOKENS = ["'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'nonce-AbC='", "'sha256-XyZ='", "*", "https:", "http:", "data:", "blob:", "https://cdn.example", "'report-sample'", "", "\u0000", "'wasm-unsafe-eval'"];
const CSP_DIRECTIVES = ["default-src", "script-src", "script-src-elem", "object-src", "base-uri", "frame-ancestors", "img-src", "style-src", "Script-Src", "1bad", "", "report-uri"];

describe("seeded fuzzing of header parsers", () => {
  it("CSP never throws and a strong verdict is never contradicted", () => {
    const { pick, list } = generator(1);
    for (let run = 0; run < RUNS; run++) {
      const policy = list(() => [pick(CSP_DIRECTIVES), ...list(() => pick(CSP_TOKENS), 5)].join(" "), 6).join(pick([";", "; ", ";;", " ; ", ", "]));
      const csp = parseCsp(policy);
      expect(["missing", "invalid", "weak", "strong"]).toContain(csp.status);
      if (csp.status === "strong") {
        expect(csp.unsafeInline || csp.unsafeEval || csp.wildcard).toBe(false);
        // Plugins are blocked by object-src or by its default-src fallback, and scripts are always governed.
        expect([csp.directives["object-src"], csp.directives["default-src"]].some((sources) => sources && sources.every((source) => source === "'none'"))).toBe(true);
        expect(csp.directives["script-src"] ?? csp.directives["default-src"]).toBeDefined();
      }
      if (csp.status === "invalid") {
        expect(csp.directives["default-src"] ?? csp.directives["script-src"] ?? csp.directives["object-src"]).toBeUndefined();
      }
    }
  });

  it("HSTS never throws and strong always means at least one year", () => {
    const { pick, list, int } = generator(2);
    const parts = () => pick(["max-age=" + int(100_000_000), "max-age=" + pick(["", "-1", "abc", "1e9", "31536000"]), "includeSubDomains", "preload", "includeSubDomains=1", "", "max-age"]);
    for (let run = 0; run < RUNS; run++) {
      const hsts = parseHsts(list(parts, 5).join(pick([";", "; ", ",", " "])));
      if (hsts.maxAge !== null) expect(Number.isSafeInteger(hsts.maxAge) && hsts.maxAge >= 0).toBe(true);
      if (hsts.status === "strong") expect(hsts.maxAge).toBeGreaterThanOrEqual(31_536_000);
    }
  });

  it("Referrer-Policy and the aggregate header posture never throw", () => {
    const { pick, list } = generator(3);
    const values = ["no-referrer", "same-origin", "strict-origin", "unsafe-url", "origin", "bogus", "", " ", "NO-REFERRER"];
    for (let run = 0; run < RUNS; run++) {
      const referrer = list(() => pick(values), 4).join(pick([",", ", ", " "]));
      expect(["missing", "invalid", "weak", "good", "strong"]).toContain(parseReferrerPolicy(referrer).status);
      const posture = analyzeHeaders({ "referrer-policy": referrer, "x-frame-options": pick(["DENY", "sameorigin", "allow-from x", "", null]), "x-content-type-options": pick(["nosniff", "NOSNIFF ", "sniff", null]) });
      expect(posture.aggregate.healthy + posture.aggregate.attention + posture.aggregate.unavailable).toBe(posture.aggregate.total);
    }
  });

  it("cookie evidence never contains a cookie value", () => {
    const { pick, list, int } = generator(4);
    for (let run = 0; run < RUNS; run++) {
      const secret = "SECRET" + int(1_000_000);
      const cookies = list(() => pick(["sid", "", "a b", "__Host-x", "="]) + "=" + secret + list(() => pick(["; Secure", "; HttpOnly", "; SameSite=Lax", ";", "; Path=/", "; Domain=x"]), 4).join(""), 5);
      expect(JSON.stringify(cookieFlags(cookies))).not.toContain(secret);
    }
  });
});

describe("seeded fuzzing of DNS parsers", () => {
  it("SPF summaries are internally consistent", () => {
    const { pick, list } = generator(5);
    const terms = ["ip4:192.0.2.1", "include:x.example", "a", "mx", "-all", "~all", "?all", "+all", "all", "redirect=y.example", "exists:%{i}.z", "-ALL", "exp=why.example", "redirect=%{d}.example", ""];
    for (let run = 0; run < RUNS; run++) {
      const records = list(() => ["v=spf1", ...list(() => pick(terms), 6)].join(" "), 3);
      const spf = summarizeSpf(records);
      const qualified = spf.status === "hardfail" || spf.status === "softfail" || spf.status === "neutral" || spf.status === "permissive";
      expect(spf.allQualifier !== null).toBe(qualified);
    }
  });

  it("DMARC parsing never throws and a valid record has a sane pct", () => {
    const { pick, list, int } = generator(6);
    const tags = () => pick(["v=DMARC1", "p=reject", "p=none", "p=bogus", "pct=" + int(200), "pct=x", "rua=mailto:a@b", "sp=quarantine", "sp=none", "t=y", "psd=n", "=", "v", ""]);
    for (let run = 0; run < RUNS; run++) {
      const parsed = parseDmarcRecord(list(tags, 6).join(pick([";", "; ", ";;"])));
      if (parsed.valid) expect(parsed.pct !== null && parsed.pct >= 0 && parsed.pct <= 100).toBe(true);
    }
  });

  it("SPF lookup counting terminates on random include graphs, including cycles", async () => {
    const { pick, list, int } = generator(7);
    for (let run = 0; run < 300; run++) {
      const domains = Array.from({ length: 2 + int(8) }, (_, index) => "d" + index + ".example");
      const records = new Map(domains.map((domain) => [domain, "v=spf1 " + list(() => pick(["include:" + pick(domains), "a", "mx", "ip4:192.0.2.1"]), 5).join(" ") + " -all"]));
      const result = await countSpfLookups(records.get(domains[0])!, async (domain) => ({ records: [records.get(domain) ?? ""], failed: false }));
      expect(result.count).toBeLessThanOrEqual(SPF_LOOKUP_LIMIT + 5 * domains.length);
      expect(result.exceeded).toBe(result.count > SPF_LOOKUP_LIMIT);
    }
  });
});

describe("seeded fuzzing of the input boundary and score", () => {
  it("host input never throws and normalizeHost only accepts DNS names", () => {
    const { pick, list } = generator(8);
    const parts = ["example", "com", "xn--bcher-kva", "127", "0", "1", "::", "[", "]", "/", ":", "@", " ", "-", "a".repeat(64), "%2e", "localhost", "http://", "https://", "user:pass@", "?x=1", "#f", "ß", "例"];
    for (let run = 0; run < RUNS; run++) {
      const raw = list(() => pick(parts), 7).join(pick(["", ".", "/", ":"]));
      const candidate = hostFromUserInput(raw);
      try {
        const host = normalizeHost(candidate);
        expect(host).toMatch(/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/);
        expect(host).not.toMatch(/^\d+\.\d+\.\d+\.\d+$/);
      } catch (error) {
        expect(error).toBeInstanceOf(InspectionInputError);
      }
    }
  });

  it("scores stay within bounds and any critical finding keeps the score below 90", () => {
    const { pick, int, list } = generator(9);
    for (let run = 0; run < RUNS; run++) {
      const findings: Finding[] = list(() => ({
        id: "f" + int(1_000), category: pick(["dns", "tls", "http"] as const), severity: pick(["critical", "warning", "info", "good"] as const),
        title: "t", summary: "s", evidence: [], scoreImpact: pick([0, -1, -5, -35, -100, 10, Number.NaN]),
      }), 8);
      const result = score(findings);
      expect(result.overall).toBeGreaterThanOrEqual(0);
      expect(result.overall).toBeLessThanOrEqual(100);
      expect(result.overall).toBeLessThanOrEqual(result.uncapped);
      if (findings.some((finding) => finding.severity === "critical")) expect(result.overall).toBeLessThan(90);
    }
  });
});
