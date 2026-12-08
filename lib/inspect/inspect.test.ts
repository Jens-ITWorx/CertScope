import { describe, expect, it } from "vitest";
import { buildCompleteness } from "./inspect";

describe("inspection completeness", () => {
  it("counts complete collectors and keeps unique issue messages", () => {
    const result = buildCompleteness(
      { _meta: { status: "ok", errors: [] } },
      { _meta: { status: "partial", errors: [{ probe: "TLS", message: "timeout" }, { probe: "TLS", message: "timeout" }] } },
      { _meta: { status: "failed", errors: [{ probe: "HTTPS", message: "failed" }] } },
    );
    expect(result).toEqual({
      status: "partial",
      complete: 1,
      total: 3,
      collectors: { dns: "ok", tls: "partial", http: "failed" },
      issues: ["timeout", "failed"],
    });
  });

  it.each(["partial", "failed"])("retains partial evidence alongside %s collectors", (otherStatus) => {
    const result = buildCompleteness(
      { _meta: { status: "partial" } },
      { _meta: { status: otherStatus } },
      { _meta: { status: otherStatus } },
    );
    expect(result.status).toBe("partial");
    expect(result.complete).toBe(0);
  });

  it("marks a report failed when every collector failed", () => {
    expect(buildCompleteness({}, {}, {}).status).toBe("failed");
  });
});
