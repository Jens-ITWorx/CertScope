import { afterEach, describe, expect, it, vi } from "vitest";

const { resolve4 } = vi.hoisted(() => ({ resolve4: vi.fn() }));
vi.mock("@/lib/inspect/dns", () => ({ createResolver: () => ({ resolve4, cancel: () => undefined }) }));

import { GET } from "./route";

describe("GET /api/ready", () => {
  afterEach(() => resolve4.mockReset());

  it("is ready when the resolver answers", async () => {
    resolve4.mockResolvedValue(["93.184.215.14"]);
    const response = await GET();
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ status: "ready", dns: { probe: "example.com", ok: true } });
  });

  it("reports degraded when DNS returns an empty address list", async () => {
    resolve4.mockResolvedValue([]);
    const response = await GET();
    expect(response.status).toBe(503);
    expect(await response.json()).toMatchObject({ status: "degraded", dns: { ok: false, code: "ENODATA" } });
  });

  it("reports degraded with 503 when DNS fails, without throwing", async () => {
    resolve4.mockRejectedValue(Object.assign(new Error("refused"), { code: "ECONNREFUSED" }));
    const response = await GET();
    expect(response.status).toBe(503);
    expect(await response.json()).toMatchObject({ status: "degraded", dns: { ok: false, code: "ECONNREFUSED" } });
  });
});
