import { describe, expect, it } from "vitest";
import { CRITICAL_CAP, TLS_CRITICAL_CAP, score } from "./score";
import type { Finding } from "./types";

const finding = (impact: number, category: Finding["category"] = "http", severity: Finding["severity"] = "warning"): Finding => ({
  id: `${category}-${impact}`,
  category,
  severity,
  title: "test",
  summary: "test",
  evidence: [],
  scoreImpact: impact,
});

describe("score", () => {
  it("uses an equal-weighted aggregate of category scores", () => {
    expect(score([finding(-18, "dns"), finding(-20, "tls"), finding(-22, "http")])).toEqual({
      overall: 80,
      uncapped: 80,
      cap: null,
      deductions: 20,
      categories: { dns: 82, tls: 80, http: 78 },
      provisional: false,
      unassessed: [],
    });
  });

  it("does not charge category deductions a second time globally", () => {
    expect(score([finding(-8), finding(-6, "tls")])).toEqual({
      overall: 95,
      uncapped: 95,
      cap: null,
      deductions: 5,
      categories: { dns: 100, tls: 94, http: 92 },
      provisional: false,
      unassessed: [],
    });
  });

  it("rounds and clamps category and overall scores", () => {
    expect(score([finding(-200, "dns"), finding(-200, "tls"), finding(-200, "http")])).toEqual({
      overall: 0,
      uncapped: 0,
      cap: null,
      deductions: 100,
      categories: { dns: 0, tls: 0, http: 0 },
      provisional: false,
      unassessed: [],
    });
  });

  it("names categories without evidence instead of passing them off as perfect", () => {
    expect(score([], { dns: "ok", tls: "failed", http: "failed" })).toMatchObject({ overall: 100, provisional: true, unassessed: ["tls", "http"] });
    expect(score([], { dns: "partial", tls: "ok", http: "ok" })).toMatchObject({ provisional: true, unassessed: [] });
  });

  it("ignores positive or non-finite score impacts", () => {
    expect(score([finding(20, "dns"), finding(Number.NaN, "tls")]).overall).toBe(100);
  });

  it("caps the overall score at red when a TLS finding is critical", () => {
    const result = score([finding(-35, "tls", "critical")]);
    expect(result.uncapped).toBe(88);
    expect(result.overall).toBe(TLS_CRITICAL_CAP);
    expect(result.deductions).toBe(100 - TLS_CRITICAL_CAP);
    expect(result.cap).toMatchObject({ limit: TLS_CRITICAL_CAP, findingId: "tls--35" });
  });

  it("keeps any other critical finding out of the healthy range", () => {
    const result = score([finding(-10, "http", "critical")]);
    expect(result).toMatchObject({ uncapped: 97, overall: CRITICAL_CAP, cap: { limit: CRITICAL_CAP, findingId: "http--10" } });
  });

  it("prefers the stricter TLS cap and reports no cap when the average is already lower", () => {
    expect(score([finding(-10, "http", "critical"), finding(-20, "tls", "critical")]).cap?.findingId).toBe("tls--20");
    expect(score([finding(-200, "dns"), finding(-200, "http"), finding(-100, "tls", "critical")])).toMatchObject({ overall: 0, cap: null });
  });

  it("never lets a critical finding produce a healthy score", () => {
    for (const category of ["dns", "tls", "http"] as const) {
      expect(score([finding(-1, category, "critical")]).overall).toBeLessThan(90);
    }
  });
});
