import { beforeEach, describe, expect, it } from "vitest";
import { demoInspection } from "./demo";
import { inspectionLogLine, prometheusText, recordInspection, recordOutcome, resetMetrics } from "./metrics";

describe("operator metrics", () => {
  beforeEach(() => resetMetrics());

  it("exposes outcome counters, collector statuses and a duration histogram", () => {
    recordInspection(demoInspection, 3_200);
    recordOutcome("rate_limited");
    const text = prometheusText();
    expect(text).toContain('certscope_inspections_total{outcome="ok"} 1');
    expect(text).toContain('certscope_inspections_total{outcome="rate_limited"} 1');
    expect(text).toContain('certscope_collector_status_total{collector="tls",status="ok"} 1');
    expect(text).toContain('certscope_inspection_duration_ms_bucket{le="2500"} 0');
    expect(text).toContain('certscope_inspection_duration_ms_bucket{le="5000"} 1');
    expect(text).toContain("certscope_inspection_duration_ms_sum 3200");
  });

  it("never includes the inspected host or addresses in logs or metrics", () => {
    recordInspection(demoInspection, 1_000);
    const output = inspectionLogLine(demoInspection, 1_000) + prometheusText();
    expect(output).not.toContain(demoInspection.host);
    for (const address of demoInspection.addresses) expect(output).not.toContain(address);
    expect(JSON.parse(inspectionLogLine(demoInspection, 1_000))).toMatchObject({ event: "inspection", score: 98, completeness: "complete" });
  });
});
