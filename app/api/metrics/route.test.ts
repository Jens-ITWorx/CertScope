import { describe, expect, it } from "vitest";
import { GET } from "./route";

describe("GET /api/metrics", () => {
  it("serves uncached Prometheus text", async () => {
    const response = GET();
    expect(response.headers.get("content-type")).toContain("text/plain; version=0.0.4");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.text()).toContain("# TYPE certscope_inspections_total counter");
  });
});
