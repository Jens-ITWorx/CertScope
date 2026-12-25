import { describe, expect, it } from "vitest";
import { demoInspection } from "./demo";
import { buildReportModel } from "./report-model";
import { buildSeal } from "./seal";

describe("buildSeal", () => {
  const model = buildReportModel(demoInspection);

  it("gives one hostname one weave and another hostname another", () => {
    expect(buildSeal("example.com", null)).toEqual(buildSeal("example.com", null));
    expect(buildSeal("example.com", null)[0].weave).not.toBe(buildSeal("example.org", null)[0].weave);
  });

  it("opens the ring once for every deduction and nowhere else", () => {
    for (const ring of buildSeal(demoInspection.host, model)) {
      expect(ring.cuts.map((cut) => cut.id)).toEqual(model.categories[ring.category].deductions.map((deduction) => deduction.id));
    }
  });

  it("claims nothing for a blank seal", () => {
    expect(buildSeal("example.com", null).every((ring) => ring.observed && ring.cuts.length === 0)).toBe(true);
  });

  it("draws no weave for a collector without evidence", () => {
    const failed = buildReportModel({ ...demoInspection, completeness: { ...demoInspection.completeness, status: "partial", complete: 2, collectors: { ...demoInspection.completeness.collectors, tls: "failed" } } });
    const tls = buildSeal("example.com", failed)[1];
    expect(tls).toMatchObject({ category: "tls", observed: false, cuts: [] });
    expect(tls.weave.match(/M/g)).toHaveLength(1);
  });

  it("stays inside the ring when deductions exceed 100 points", () => {
    const findings = [1, 2, 3].map((index) => ({ ...demoInspection.findings[0], id: `f${index}`, category: "http" as const, severity: "critical" as const, scoreImpact: -50 }));
    const http = buildSeal("example.com", buildReportModel({ ...demoInspection, findings, score: { ...demoInspection.score, categories: { dns: 100, tls: 100, http: 0 } } }))[2];
    expect(http.weave).toBe("");
    expect(http.cuts).toHaveLength(2);
  });
});
