import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { InspectionAbortedError } from "./deadline";
import { followRedirectChain, requestOnce, validateProbeUrl } from "./http";

const response = (url: string, status: number, location: string | null = null) => ({ url, status, location, headers: {} });
const publicResolution = (addresses: string[]) => ({ addresses, families: { ipv4: { addresses, status: "ok" as const, error: null }, ipv6: { addresses: [], status: "absent" as const, error: null } }, _meta: { status: "ok" as const, partial: false, errors: [] } });

describe("HTTP target policy", () => {
  it.each(["ftp://example.com/", "https://user:pass@example.com/", "https://example.com:8443/", "https://127.0.0.1/"])('rejects unsafe target %s', (value) => {
    expect(() => validateProbeUrl(new URL(value))).toThrow();
  });

  it("accepts standard public-host HTTP(S) targets", () => {
    expect(() => validateProbeUrl(new URL("https://example.com/path?q=1"))).not.toThrow();
  });
});

describe("redirect chain", () => {
  it("follows bounded valid redirects with an injected transport", async () => {
    const requester = async (url: URL) => url.pathname === "/"
      ? response(url.toString(), 302, "/final")
      : response(url.toString(), 200);
    const chain = await followRedirectChain(new URL("https://example.com/"), requester);
    expect(chain).toHaveLength(2);
    expect(chain[1].status).toBe(200);
  });

  it("records relative and protocol-relative redirects", async () => {
    const requester = async (url: URL) => url.pathname === "/" ? response(url.toString(), 301, "//example.com/final") : response(url.toString(), 204);
    const chain = await followRedirectChain(new URL("https://example.com/"), requester);
    expect(chain.at(-1)?.status).toBe(204);
  });

  it("blocks HTTPS to HTTP downgrades before requesting the target", async () => {
    const requested: string[] = [];
    const requester = async (url: URL) => { requested.push(url.toString()); return response(url.toString(), 302, "http://example.com/"); };
    const chain = await followRedirectChain(new URL("https://example.com/"), requester);
    expect(chain.at(-1)).toMatchObject({ code: "HTTPS_DOWNGRADE" });
    expect(requested).toEqual(["https://example.com/"]);
  });

  it("detects self-loops and multi-hop normalized loops", async () => {
    const self = await followRedirectChain(new URL("https://example.com/"), async (url) => response(url.toString(), 301, url.toString()));
    expect(self.at(-1)).toMatchObject({ code: "REDIRECT_LOOP" });
    const cycle = await followRedirectChain(new URL("https://example.com/a"), async (url) => url.pathname === "/a" ? response(url.toString(), 302, "/b") : response(url.toString(), 302, "/a"));
    expect(cycle.at(-1)).toMatchObject({ code: "REDIRECT_LOOP" });
    const equivalent = await followRedirectChain(new URL("https://EXAMPLE.com./"), async (url) => response(url.toString(), 302, "https://example.com/"));
    expect(equivalent.at(-1)).toMatchObject({ code: "REDIRECT_LOOP" });
  });

  it("records unsafe redirects and redirect budget exhaustion", async () => {
    const unsafe = await followRedirectChain(new URL("https://example.com/"), async (url) => response(url.toString(), 302, "http://127.0.0.1/admin"));
    expect(unsafe.at(-1)).toMatchObject({ error: expect.any(String), code: "REDIRECT_TARGET_BLOCKED" });
    const limited = await followRedirectChain(new URL("https://example.com/"), async (url) => response(url.toString(), 302, "/again"), 1);
    expect(limited.at(-1)).toMatchObject({ code: "REDIRECT_LIMIT" });
  });

  it("redacts redirect userinfo from error evidence", async () => {
    const chain = await followRedirectChain(new URL("https://example.com/"), async (url) => response(url.toString(), 302, "https://user:secret@example.com/private"));
    expect(chain.at(-1)).toMatchObject({ code: "REDIRECT_TARGET_BLOCKED" });
    expect(JSON.stringify(chain)).not.toContain("secret");
  });

  it("enforces the total deadline across slow hops", async () => {
    vi.useFakeTimers();
    try {
      const start = new URL("https://example.com/");
      const inspection = followRedirectChain(start, async (url) => {
        await new Promise((resolve) => setTimeout(resolve, 6));
        return url.pathname === "/"
          ? response(url.toString(), 302, "/final")
          : response(url.toString(), 200);
      }, 3, Date.now() + 10);

      await vi.advanceTimersByTimeAsync(10);
      const chain = await inspection;
      expect(chain).toMatchObject([
        { url: start.href, status: 302 },
        { url: new URL("/final", start).href, error: "HTTP request timed out." },
      ]);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("multi-address HTTP strategy", () => {
  it("tries the next validated public address after a transport failure", async () => {
    const attempts: string[] = [];
    const result = await requestOnce(new URL("https://example.com/"), Date.now() + 1_000, {
      resolve: async () => publicResolution(["1.1.1.1", "2.2.2.2"]),
      request: async (url, address) => {
        attempts.push(address);
        if (address === "1.1.1.1") throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
        return response(url.toString(), 200);
      },
    });
    expect(result).toMatchObject({ status: 200, address: "2.2.2.2" });
    expect(attempts).toEqual(["1.1.1.1", "2.2.2.2"]);
    expect(result.attempts).toEqual([{ address: "1.1.1.1", error: "HTTP request failed (ECONNREFUSED)." }]);
  });

  it("rejects an unsafe address returned by a resolver before any request", async () => {
    const attempted: string[] = [];
    await expect(requestOnce(new URL("https://example.com/"), Date.now() + 1_000, {
      resolve: async () => publicResolution(["1.1.1.1", "127.0.0.1"]),
      request: async (_url, address) => { attempted.push(address); return response("https://example.com/", 200); },
    })).rejects.toThrow(/non-public address space/);
    expect(attempted).toEqual([]);
  });
});

describe("per-inspection resolution reuse", () => {
  it("reuses the validated DNS resolution and resolves each redirect host once", async () => {
    const { collectHttp } = await import("./http");
    const resolved: string[] = [];
    const requested: string[] = [];
    const result = await collectHttp("example.com", {
      resolution: publicResolution(["1.1.1.1"]),
      resolve: async (hostname) => { resolved.push(hostname); return publicResolution(["2.2.2.2"]); },
      request: async (url, address) => {
        requested.push(url.toString() + " @" + address);
        if (url.protocol === "http:") return response(url.toString(), 301, "https://www.example.com/");
        if (url.hostname === "example.com") return response(url.toString(), 301, "https://www.example.com/");
        return url.pathname === "/" ? response(url.toString(), 302, "/home") : response(url.toString(), 200);
      },
    });
    expect(resolved).toEqual(["www.example.com"]);
    // The plain-HTTP probe and the HTTPS chain run concurrently.
    expect([...requested].sort()).toEqual([
      "http://example.com/ @1.1.1.1",
      "https://example.com/ @1.1.1.1",
      "https://www.example.com/ @2.2.2.2",
      "https://www.example.com/home @2.2.2.2",
    ]);
    expect(result.finalUrl).toBe("https://www.example.com/home");
  });

  it("never reuses an unsafe seed resolution", async () => {
    const { collectHttp } = await import("./http");
    const { InspectionPolicyError } = await import("./policy");
    await expect(collectHttp("example.com", { resolution: publicResolution(["127.0.0.1"]), request: async () => ({}) })).rejects.toBeInstanceOf(InspectionPolicyError);
  });
});

describe("cookie evidence", () => {
  it("keeps names and security flags but never cookie values", async () => {
    const { cookieFlags } = await import("./http");
    const flags = cookieFlags(["session=s3cr3t-token; Path=/; Secure; HttpOnly; SameSite=Lax", "pref=dark; Path=/", "=odd"]);
    expect(flags).toEqual([
      { name: "session", secure: true, httpOnly: true, sameSite: "lax" },
      { name: "pref", secure: false, httpOnly: false, sameSite: null },
      { name: "(unnamed)", secure: false, httpOnly: false, sameSite: null },
    ]);
    expect(JSON.stringify(flags)).not.toContain("s3cr3t");
    expect(cookieFlags(undefined)).toEqual([]);
  });
});

describe("the real HTTP transport", () => {
  const originalRequest = http.request;
  const seen: http.RequestOptions[] = [];
  let server: http.Server;
  let handler: http.RequestListener;

  /** Sends what CertScope addresses to a public host to a local test server instead, and records it. */
  beforeEach(async () => {
    seen.length = 0;
    server = http.createServer((request, response) => handler(request, response));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    vi.spyOn(http, "request").mockImplementation(((options: http.RequestOptions, callback: (response: http.IncomingMessage) => void) => {
      seen.push(options);
      return originalRequest({ ...options, hostname: "127.0.0.1", port }, callback);
    }) as typeof http.request);
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });
  const probe = (deadline?: number, signal?: AbortSignal) => requestOnce(new URL("http://example.com/start?q=1"), deadline, { signal, resolve: async () => publicResolution(["93.184.215.14"]) });

  it("connects to the validated address, names the host and keeps only headers", async () => {
    let received: http.IncomingMessage | undefined;
    handler = (request, response) => {
      received = request;
      response.writeHead(301, { location: "https://example.com/", "x-content-type-options": "nosniff", "set-cookie": ["sid=s3cr3t; Secure"], "x-other": "ignored" });
      response.end("body that is never read");
    };
    const hop = await probe();
    expect(seen).toEqual([expect.objectContaining({ hostname: "93.184.215.14", port: 80, method: "GET", path: "/start?q=1" })]);
    expect(received?.headers.host).toBe("example.com");
    expect(received?.headers["user-agent"]).toMatch(/^CertScope\//);
    expect(hop).toMatchObject({ status: 301, location: "https://example.com/", address: "93.184.215.14", attempts: [], cookies: [{ name: "sid", secure: true }] });
    expect(hop.headers).toMatchObject({ "x-content-type-options": "nosniff", "strict-transport-security": null });
    expect(JSON.stringify(hop)).not.toMatch(/s3cr3t|x-other|never read/);
  });

  it("combines repeated security headers instead of reporting them as invalid", async () => {
    handler = (_request, response) => {
      response.setHeader("X-Content-Type-Options", ["nosniff", "nosniff"]);
      response.setHeader("X-Frame-Options", ["DENY", "DENY"]);
      response.end();
    };
    const posture = (await probe()).headerPosture;
    expect(posture?.nosniff.status).toBe("strong");
    expect(posture?.frameProtection.status).toBe("strong");
  });

  it("gives up on a silent server when the deadline passes", async () => {
    handler = () => undefined;
    const hop = await probe(Date.now() + 80);
    expect(hop).toMatchObject({ attempts: [{ address: "93.184.215.14", error: expect.stringMatching(/timed out/i) }] });
  });

  it("records a dropped connection as an attempt", async () => {
    handler = (request) => { request.socket.destroy(); };
    expect(await probe()).toMatchObject({ error: "HTTP request failed for all resolved addresses.", attempts: [{ address: "93.184.215.14" }] });
  });

  it("stops at once when the client disconnects", async () => {
    const controller = new AbortController();
    handler = () => controller.abort();
    await expect(probe(undefined, controller.signal)).rejects.toBeInstanceOf(InspectionAbortedError);
    await expect(probe(undefined, controller.signal)).rejects.toBeInstanceOf(InspectionAbortedError);
  });
});
