import { describe, expect, it } from "vitest";
import { demoInspection } from "./demo";
import { compareReports, hasChanges, remediationChecklist, scoreBreakdown } from "./report-insights";
import type { InspectionResult } from "./types";

describe("report insights", () => {
  it("lists every negative score impact per category", () => {
    const breakdown = scoreBreakdown(demoInspection);
    expect(breakdown.map((item) => item.category)).toEqual(["dns", "tls", "http"]);
    const http = breakdown.find((item) => item.category === "http")!;
    expect(http.score).toBe(demoInspection.score.categories.http);
    expect(100 + http.deductions.reduce((sum, item) => sum + item.scoreImpact, 0)).toBe(http.score);
    expect(breakdown.flatMap((item) => item.deductions).every((item) => item.scoreImpact < 0)).toBe(true);
  });

  it("compares reports by stable finding ID and score deltas", () => {
    const fixed: InspectionResult = {
      ...demoInspection,
      findings: demoInspection.findings.filter((finding) => finding.scoreImpact === 0),
      score: { ...demoInspection.score, overall: 100, uncapped: 100, categories: { dns: 100, tls: 100, http: 100 } },
    };
    const comparison = compareReports(demoInspection, fixed);
    expect(comparison.overallDelta).toBe(2);
    expect(comparison.categoryDeltas).toEqual({ dns: 0, tls: 0, http: 6 });
    expect(comparison.resolved.map((finding) => finding.id)).toEqual(demoInspection.findings.filter((finding) => finding.scoreImpact < 0).map((finding) => finding.id));
    expect(comparison.added).toEqual([]);
    expect(hasChanges(comparison)).toBe(true);
    expect(hasChanges(compareReports(demoInspection, demoInspection))).toBe(false);
  });

  it("builds a checklist only from actionable findings", () => {
    const checklist = remediationChecklist(demoInspection);
    expect(checklist).toContain("- [ ] ");
    expect(checklist.split("\n").filter((line) => line.startsWith("- [ ]"))).toHaveLength(
      demoInspection.findings.filter((finding) => finding.remediation && (finding.scoreImpact < 0 || finding.severity !== "info")).length,
    );
    expect(remediationChecklist({ ...demoInspection, findings: [] })).toContain("No actionable findings.");
  });
});

it("separates lost passes from resolved problems and tracks certificate changes", () => {
  const after = { ...demoInspection, findings: demoInspection.findings.filter(item => item.id !== "http.hsts_strong"),
    tls: { ...demoInspection.tls, validTo: "2030-01-01" } };
  const diff = compareReports(demoInspection, after);
  expect(diff.resolved).toEqual([]);
  expect(diff.lost.map(item => item.id)).toEqual(["http.hsts_strong"]);
  expect(diff.evidence).toContain("TLS · validTo");
  expect(compareReports(after, demoInspection).passed).toHaveLength(1);
  expect(hasChanges(compareReports(demoInspection, { ...demoInspection, tls: after.tls }))).toBe(true);
});

it("does not infer resolution from missing observations", () => {
  const partial: InspectionResult = {
    ...demoInspection, findings: [],
    completeness: { ...demoInspection.completeness, status: "partial",
      collectors: { ...demoInspection.completeness.collectors, http: "failed" } },
  };
  const diff = compareReports(demoInspection, partial);
  expect(diff.lost.some(item => item.category === "http")).toBe(false);
  expect(diff.resolved.some(item => item.category === "http")).toBe(false);
});

it("detects changed findings even when scores stay equal", () => {
  const findings = demoInspection.findings.map(item => ({ ...item, summary: "Changed observation" }));
  expect(compareReports(demoInspection, { ...demoInspection, findings }).changed).toHaveLength(findings.length);
});
