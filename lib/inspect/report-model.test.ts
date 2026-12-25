import { describe, expect, it } from "vitest";
import { demoInspection } from "./demo";
import { buildReportModel, evidenceTargetFor, resolveEvidencePointer, toneForScore } from "./report-model";
import type { Finding, InspectionResult } from "./types";

const critical: Finding = { id: "tls.expired", category: "tls", severity: "critical", title: "Certificate expired", summary: "Expired.", evidence: ["tls.daysRemaining"], scoreImpact: -60 };

describe("report model", () => {
  it("derives counts, deductions and the overall explanation from one report", () => {
    const model = buildReportModel(demoInspection);
    expect(model.counts).toEqual({ all: 6, critical: 0, warning: 1, info: 2, good: 3 });
    expect(model.counts.all).toBe(model.counts.critical + model.counts.warning + model.counts.info + model.counts.good);
    expect(model.costing).toBe(1);
    expect(model.findings[0].id).toBe("http.csp_missing");
    expect(model.categories.http).toMatchObject({ score: 94, removed: 6, tone: "steady", observed: true, floored: false, findingCount: 4 });
    expect(model.categories.http.deductions).toEqual([{ id: "http.csp_missing", title: "Content-Security-Policy is missing", scoreImpact: -6, severity: "warning" }]);
    for (const category of Object.values(model.categories)) {
      expect(100 - category.deductions.reduce((sum, deduction) => sum - deduction.scoreImpact, 0)).toBe(category.score);
    }
    expect(model.overall).toMatchObject({ value: 98, uncapped: 98, cap: null, tone: "steady", explanation: "(DNS 100 + TLS 100 + HTTP 94) ÷ 3 = 98 (rounded)" });
    expect(model.posture).toBe("steady");
    expect(model.timings).toBeNull();
  });

  it("never colours scores that rest on missing evidence", () => {
    const partial: InspectionResult = {
      ...demoInspection,
      completeness: { status: "partial", complete: 2, total: 3, collectors: { dns: "ok", tls: "failed", http: "ok" }, issues: ["TLS timed out"] },
    };
    const model = buildReportModel(partial);
    expect(model.categories.tls).toMatchObject({ observed: false, tone: "unknown", removed: 0 });
    expect(model.overall).toMatchObject({ provisional: true, tone: "unknown", explanation: "Based on incomplete evidence" });
    expect(model.posture).toBe("partial");
    const failed = buildReportModel({ ...partial, completeness: { ...partial.completeness, status: "failed", complete: 0 } });
    expect(failed.overall.value).toBeNull();
    expect(failed.posture).toBe("failed");
  });

  it("reports caps, clamped categories and collector timings", () => {
    const capped: InspectionResult = {
      ...demoInspection,
      findings: [...demoInspection.findings, critical, { ...critical, id: "tls.mismatch", scoreImpact: -60 }],
      score: { overall: 49, uncapped: 65, cap: { limit: 49, findingId: "tls.expired", reason: "Critical TLS finding." }, deductions: 51, categories: { dns: 100, tls: 0, http: 94 }, provisional: false, unassessed: [] },
      timings: { dnsMs: 120, tlsMs: 300, httpMs: 450, totalMs: 575 },
    };
    const model = buildReportModel(capped);
    expect(model.categories.tls).toMatchObject({ score: 0, removed: 100, floored: true, tone: "alert" });
    expect(model.overall.explanation).toBe("Capped at 49 by a critical finding; the average is 65");
    expect(model.posture).toBe("alert");
    expect(model.timings).toEqual({ totalMs: 575, scaleMs: 575, segments: [
      { category: "dns", startMs: 0, durationMs: 120 },
      { category: "tls", startMs: 120, durationMs: 300 },
      { category: "http", startMs: 120, durationMs: 450 },
    ] });
  });

  it("uses the documented tone thresholds", () => {
    expect([100, 90, 89, 75, 74, 0].map(toneForScore)).toEqual(["steady", "steady", "caution", "caution", "alert", "alert"]);
  });

  it("resolves evidence pointers to the observed values", () => {
    expect(resolveEvidencePointer(demoInspection, "http.httpsChain[].headers.server")).toEqual(["nginx"]);
    expect(resolveEvidencePointer(demoInspection, "http.httpsChain[].headers.content-security-policy")).toEqual([null]);
    expect(resolveEvidencePointer(demoInspection, "http.httpsChain[0].status")).toEqual([200]);
    expect(resolveEvidencePointer(demoInspection, "dns.dmarc")).toEqual([["v=DMARC1; p=none; rua=mailto:dmarc@example.net"]]);
    expect(resolveEvidencePointer(demoInspection, "tls.endpoints[].problem")).toEqual([]);
    expect(resolveEvidencePointer(demoInspection, "not a pointer")).toEqual([]);
  });

  it("maps findings to the evidence section that shows them", () => {
    expect(evidenceTargetFor(demoInspection.findings[0])).toEqual({ tab: "http", id: "http-header-posture" });
    expect(evidenceTargetFor({ category: "dns", evidence: ["dns.dmarc"] })).toEqual({ tab: "dns", id: "dns-mail-posture" });
    expect(evidenceTargetFor({ category: "tls", evidence: ["tls.legacyProtocols"] })).toEqual({ tab: "tls", id: "tls-connection" });
    expect(evidenceTargetFor({ category: "tls", evidence: ["tls._meta"] })).toEqual({ tab: "tls", id: "tls-collector" });
  });
});
