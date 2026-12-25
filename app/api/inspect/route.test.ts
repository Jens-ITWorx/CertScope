import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { InspectionInputError, InspectionResolutionError } from "@/lib/inspect/policy";
import { InspectionAbortedError } from "@/lib/inspect/deadline";
import { demoInspection } from "@/lib/inspect/demo";

const report = { ...demoInspection, host: "example.com" };

const { inspectMock } = vi.hoisted(() => ({ inspectMock: vi.fn() }));
vi.mock("@/lib/inspect/inspect", () => ({ inspectHost: inspectMock }));

import { classifyInspectionError, GET, HEAD } from "./route";

function request(host = "example.com", headers: Record<string, string> = {}) {
  return new NextRequest("http://localhost/api/inspect?host=" + encodeURIComponent(host), { headers });
}

describe("GET /api/inspect error classification", () => {
  beforeEach(() => inspectMock.mockReset());

  it("returns a report with no-store caching on success", async () => {
    inspectMock.mockResolvedValue(report);
    const response = await GET(request());
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual(report);
  });

  it("answers HEAD without running an inspection", () => {
    const response = HEAD();
    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("GET");
    expect(inspectMock).not.toHaveBeenCalled();
  });

  it("maps user input and resolution policy errors to client errors", async () => {
    inspectMock.mockRejectedValueOnce(new InspectionInputError("invalid host"));
    expect((await GET(request("bad input"))).status).toBe(400);
    inspectMock.mockRejectedValueOnce(new InspectionResolutionError("not found"));
    expect((await GET(request("missing.example"))).status).toBe(422);
  });

  it("refuses cross-site browser requests before probing", async () => {
    for (const site of ["cross-site", "same-site"]) {
      const response = await GET(request("example.com", { "sec-fetch-site": site }));
      expect(response.status).toBe(403);
    }
    expect(inspectMock).not.toHaveBeenCalled();
  });

  it("accepts same-origin browser requests and non-browser clients", async () => {
    inspectMock.mockResolvedValue(report);
    expect((await GET(request("example.com", { "sec-fetch-site": "same-origin" }))).status).toBe(200);
    expect((await GET(request("example.com", { "sec-fetch-site": "none" }))).status).toBe(200);
    expect((await GET(request("example.com"))).status).toBe(200);
  });

  it("passes the request signal to the inspection and maps a disconnect to 499 without logging", async () => {
    inspectMock.mockImplementationOnce(async (_host: string, options: { signal?: AbortSignal }) => {
      expect(options.signal).toBeInstanceOf(AbortSignal);
      throw new InspectionAbortedError();
    });
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    expect((await GET(request())).status).toBe(499);
    expect(error).not.toHaveBeenCalled();
    error.mockRestore();
  });

  it("advertises the fair-use budget with RateLimit header fields", async () => {
    inspectMock.mockResolvedValue(report);
    const response = await GET(request());
    expect(response.headers.get("ratelimit-policy")).toBe("30;w=60");
    expect(response.headers.get("ratelimit")).toMatch(/^limit=30, remaining=\d+, reset=60$/);
  });

  it("classifies unexpected failures as a generic 500 without exposing details", () => {
    expect(classifyInspectionError(new Error("private upstream detail"))).toEqual({
      status: 500,
      message: "Inspection service is temporarily unavailable. Try again shortly.",
    });
  });

});
