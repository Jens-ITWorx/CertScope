import { EventEmitter } from "node:events";
import type tls from "node:tls";
import { describe, expect, it } from "vitest";
import { analyzeHeaders, type HeaderMap } from "./headers";
import type { CandidateRequester, CookieFlags } from "./http";
import { inspectHost } from "./inspect";
import { InspectionPolicyError, type PublicResolution } from "./policy";
import type { ResolverFactory, ResolverLike } from "./dns";
import type { TlsConnector } from "./tls";
import type { InspectionResult } from "./types";

/**
 * Full-pipeline scenarios: hostname policy, all three collectors, every rule
 * and the score run against a scripted world, so a change in any of them shows
 * up as a deliberate diff here. No network is used.
 */
const NOW = Date.parse("2026-06-01T00:00:00Z");

type Cert = { cn: string; san: string; validTo: string; authorized?: boolean; authorizationError?: string; fingerprint?: string };
type HttpAnswer = { status: number; location?: string; headers?: HeaderMap; cookies?: CookieFlags[] };
type World = {
  dns: Record<string, { a?: string[]; aaaa?: string[]; mx?: Array<{ exchange: string; priority: number }>; ns?: string[]; txt?: string[]; caa?: Array<Record<string, unknown>> }>;
  tls?: Record<string, Cert | "refuse" | "legacy-only">;
  legacy?: boolean;
  http?: Record<string, HttpAnswer | "refuse">;
};

const absent = () => Promise.reject(Object.assign(new Error("ENODATA"), { code: "ENODATA" }));

function fakes(world: World) {
  const calls = { tls: [] as string[], http: [] as string[] };
  const record = (name: string) => world.dns[name.toLowerCase()];
  const resolverFactory: ResolverFactory = () => ({
    resolve4: ((name: string) => record(name)?.a?.length ? Promise.resolve(record(name)!.a) : absent()) as unknown as ResolverLike["resolve4"],
    resolve6: ((name: string) => record(name)?.aaaa?.length ? Promise.resolve(record(name)!.aaaa) : absent()) as unknown as ResolverLike["resolve6"],
    resolveMx: ((name: string) => record(name)?.mx ? Promise.resolve(record(name)!.mx) : absent()) as unknown as ResolverLike["resolveMx"],
    resolveNs: ((name: string) => record(name)?.ns ? Promise.resolve(record(name)!.ns) : absent()) as unknown as ResolverLike["resolveNs"],
    resolveTxt: ((name: string) => record(name)?.txt ? Promise.resolve(record(name)!.txt!.map((value) => [value])) : absent()) as unknown as ResolverLike["resolveTxt"],
    resolveCaa: ((name: string) => record(name)?.caa ? Promise.resolve(record(name)!.caa) : absent()) as unknown as ResolverLike["resolveCaa"],
    cancel: () => undefined,
  });
  const resolveHost = async (hostname: string): Promise<PublicResolution> => {
    const addresses = [...(record(hostname)?.a ?? []), ...(record(hostname)?.aaaa ?? [])];
    return { addresses, families: { ipv4: { addresses: record(hostname)?.a ?? [], status: "ok", error: null }, ipv6: { addresses: [], status: "absent", error: null } }, _meta: { status: "ok", partial: false, errors: [] } };
  };
  const tlsConnect: TlsConnector = ((options) => {
    const address = String(options.host);
    const socket = new EventEmitter() as EventEmitter & Record<string, unknown>;
    socket.destroy = () => undefined;
    const behaviour = world.tls?.[address];
    if (options.maxVersion === "TLSv1.1") {
      socket.getProtocol = () => "TLSv1";
      queueMicrotask(() => world.legacy ? socket.emit("secureConnect") : socket.emit("error", Object.assign(new Error("alert"), { code: "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION" })));
      return socket as unknown as ReturnType<typeof tls.connect>;
    }
    calls.tls.push(address);
    if (behaviour === "legacy-only") {
      queueMicrotask(() => socket.emit("error", Object.assign(new Error("unsupported protocol"), { code: "ERR_SSL_UNSUPPORTED_PROTOCOL" })));
      return socket as unknown as ReturnType<typeof tls.connect>;
    }
    if (!behaviour || behaviour === "refuse") {
      queueMicrotask(() => socket.emit("error", Object.assign(new Error("refused"), { code: "ECONNREFUSED" })));
      return socket as unknown as ReturnType<typeof tls.connect>;
    }
    socket.authorized = behaviour.authorized ?? true;
    socket.authorizationError = behaviour.authorized === false ? behaviour.authorizationError ?? "UNABLE_TO_VERIFY_LEAF_SIGNATURE" : null;
    socket.alpnProtocol = "h2";
    socket.getProtocol = () => "TLSv1.3";
    socket.getCipher = () => ({ name: "TLS_AES_128_GCM_SHA256", standardName: "TLS_AES_128_GCM_SHA256", version: "TLSv1.3" });
    socket.getPeerCertificate = () => ({ subject: { CN: behaviour.cn }, issuer: { CN: "Golden CA" }, subjectaltname: behaviour.san, valid_from: "Jan 01 00:00:00 2026 GMT", valid_to: behaviour.validTo, fingerprint256: behaviour.fingerprint ?? "AA:BB", bits: 256, asn1Curve: "prime256v1" });
    queueMicrotask(() => socket.emit("secureConnect"));
    return socket as unknown as ReturnType<typeof tls.connect>;
  }) as TlsConnector;
  const httpRequest: CandidateRequester = async (url, address) => {
    calls.http.push(url.toString() + " @" + address);
    const answer = world.http?.[url.toString()];
    if (!answer || answer === "refuse") throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
    const headers = answer.headers ?? {};
    return { url: url.toString(), address, status: answer.status, location: answer.location ?? null, headers, cookies: answer.cookies ?? [], headerPosture: analyzeHeaders(headers) };
  };
  return { calls, testing: { resolverFactory, resolveHost, tlsConnect, httpRequest, now: NOW } };
}

const secureHeaders: HeaderMap = {
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "content-security-policy": "script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
};
const validCert: Cert = { cn: "golden.example", san: "DNS:golden.example", validTo: "Jan 01 00:00:00 2027 GMT" };
const healthyWorld = (): World => ({
  dns: {
    "golden.example": { a: ["93.184.215.14"], ns: ["ns1.example.net"], mx: [{ exchange: "mx.golden.example", priority: 10 }], txt: ["v=spf1 ip4:93.184.215.0/24 -all"], caa: [{ critical: 0, issue: "letsencrypt.org" }] },
    "_dmarc.golden.example": { txt: ["v=DMARC1; p=reject"] },
    "_mta-sts.golden.example": { txt: ["v=STSv1; id=1"] },
  },
  tls: { "93.184.215.14": validCert },
  http: {
    "http://golden.example/": { status: 301, location: "https://golden.example/" },
    "https://golden.example/": { status: 200, headers: secureHeaders, cookies: [{ name: "sid", secure: true, httpOnly: true, sameSite: "lax" }] },
  },
});

function summary(result: InspectionResult) {
  return {
    score: result.score.overall,
    cap: result.score.cap?.findingId ?? null,
    categories: result.score.categories,
    problems: result.findings.filter((finding) => finding.severity !== "good").map((finding) => finding.id),
    passed: result.findings.filter((finding) => finding.severity === "good").map((finding) => finding.id),
  };
}

describe("golden inspection scenarios", () => {
  it("healthy host: perfect score and an explained list of passed controls", async () => {
    const { testing } = fakes(healthyWorld());
    expect(summary(await inspectHost("golden.example", { testing }))).toMatchSnapshot();
  });

  it("no HTTPS at all: refused port 443 is critical and caps the score at red", async () => {
    const world = healthyWorld();
    world.tls = { "93.184.215.14": "refuse" };
    world.http = { "http://golden.example/": { status: 200, headers: {} }, "https://golden.example/": "refuse" };
    const result = summary(await inspectHost("golden.example", { testing: fakes(world).testing }));
    expect(result.score).toBeLessThan(50);
    expect(result.problems).toContain("tls.https_unavailable");
    expect(result).toMatchSnapshot();
  });

  it("expired certificate: critical, capped and no praise for the certificate", async () => {
    const world = healthyWorld();
    world.tls = { "93.184.215.14": { ...validCert, validTo: "Jan 01 00:00:00 2026 GMT" } };
    const result = summary(await inspectHost("golden.example", { testing: fakes(world).testing }));
    expect(result.cap).toBe("tls.expired");
    expect(result.passed).not.toContain("tls.trusted");
    expect(result).toMatchSnapshot();
  });

  it("expired intermediate behind a valid leaf: critical and capped, never a perfect score", async () => {
    const world = healthyWorld();
    world.tls = { "93.184.215.14": { ...validCert, authorized: false, authorizationError: "CERT_HAS_EXPIRED" } };
    const result = await inspectHost("golden.example", { testing: fakes(world).testing });
    expect(result.score.cap?.findingId).toBe("tls.verification");
    expect(result.findings.find((finding) => finding.id === "tls.verification")?.summary).toContain("another certificate in its chain");
    expect(summary(result)).toMatchSnapshot();
  });

  it("TLS 1.0-only server: an observed critical failure, not missing evidence", async () => {
    const world = healthyWorld();
    world.legacy = true;
    world.tls = { "93.184.215.14": "legacy-only" };
    world.http!["https://golden.example/"] = "refuse";
    const result = summary(await inspectHost("golden.example", { testing: fakes(world).testing }));
    expect(result.cap).toBe("tls.legacy_only");
    expect(result.problems).not.toContain("tls.legacy_protocol");
    expect(result).toMatchSnapshot();
  });

  it("permissive mail and legacy TLS: warnings without a cap", async () => {
    const world = healthyWorld();
    world.legacy = true;
    world.dns["golden.example"].txt = ["v=spf1 +all"];
    world.dns["_dmarc.golden.example"] = { txt: ["v=DMARC1; p=none"] };
    const result = summary(await inspectHost("golden.example", { testing: fakes(world).testing }));
    expect(result.cap).toBeNull();
    expect(result.problems).toEqual(expect.arrayContaining(["dns.spf_permissive", "dns.dmarc_monitor", "tls.legacy_protocol"]));
    expect(result).toMatchSnapshot();
  });
});

describe("SSRF boundary, end to end", () => {
  it("rejects a hostname that resolves to private space before any connection", async () => {
    const world = healthyWorld();
    world.dns["golden.example"].a = ["10.0.0.5"];
    const { calls, testing } = fakes(world);
    await expect(inspectHost("golden.example", { testing })).rejects.toBeInstanceOf(InspectionPolicyError);
    expect(calls).toEqual({ tls: [], http: [] });
  });

  it("rejects a host with any non-public answer even next to a public one", async () => {
    const world = healthyWorld();
    world.dns["golden.example"].a = ["93.184.215.14", "127.0.0.1"];
    const { calls, testing } = fakes(world);
    await expect(inspectHost("golden.example", { testing })).rejects.toBeInstanceOf(InspectionPolicyError);
    expect(calls).toEqual({ tls: [], http: [] });
  });

  it("blocks a redirect into private space without requesting it", async () => {
    const world = healthyWorld();
    world.dns["internal.golden.example"] = { a: ["192.168.1.10"] };
    world.http!["https://golden.example/"] = { status: 302, location: "https://internal.golden.example/admin" };
    const { calls, testing } = fakes(world);
    const result = await inspectHost("golden.example", { testing });
    expect(calls.http.some((call) => call.includes("internal.golden.example"))).toBe(false);
    expect(result.findings.map((finding) => finding.id)).toContain("http.redirect_blocked");
  });

  it("refuses IP literals, URLs with credentials and single-label names as input", async () => {
    for (const input of ["127.0.0.1", "[::1]", "localhost", "https://user:pass@golden.example/", "metadata"]) {
      const { calls, testing } = fakes(healthyWorld());
      await expect(inspectHost(input, { testing })).rejects.toThrow();
      expect(calls).toEqual({ tls: [], http: [] });
    }
  });
});
