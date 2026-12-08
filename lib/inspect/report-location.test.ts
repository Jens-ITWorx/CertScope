import { describe, expect, it } from "vitest";
import { readReportLocation, reportPath } from "./report-location";

describe("report location", () => {
  it("reads demo, host and empty locations", () => {
    expect(readReportLocation("")).toEqual({ kind: "none" });
    expect(readReportLocation("?demo")).toEqual({ kind: "demo" });
    expect(readReportLocation("?host=example.com")).toEqual({ kind: "host", host: "example.com" });
    expect(readReportLocation("?host=%20")).toEqual({ kind: "none" });
  });

  it("normalizes pasted URLs in the host parameter like the input field does", () => {
    expect(readReportLocation("?host=" + encodeURIComponent("https://www.example.com/path"))).toEqual({ kind: "host", host: "www.example.com" });
  });

  it("round-trips through the generated path", () => {
    for (const location of [{ kind: "none" as const }, { kind: "demo" as const }, { kind: "host" as const, host: "xn--bcher-kva.example" }]) {
      const path = reportPath(location);
      expect(readReportLocation(path.slice(1))).toEqual(location);
    }
  });
});
