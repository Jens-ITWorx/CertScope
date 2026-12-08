import { describe, expect, it } from "vitest";
import { collectDns, isAbsentDnsError, parseDmarcRecord, summarizeDmarc, summarizeSpf, type ResolverFactory, type ResolverLike } from "./dns";

function codedError(code: string) {
  return Object.assign(new Error(code), { code });
}

describe("DNS error and family handling", () => {
  it.each(["ENODATA", "ENOTFOUND", "EAI_NONAME"])('treats %s as legitimate record absence', (code) => {
    expect(isAbsentDnsError({ code })).toBe(true);
  });

  it.each(["ESERVFAIL", "ETIMEOUT", "EREFUSED"])('treats %s as a probe failure', (code) => {
    expect(isAbsentDnsError({ code })).toBe(false);
  });

  it("keeps IPv4 evidence when the IPv6 family times out", async () => {
    const resolverFactory: ResolverFactory = () => ({
      resolve4: (async () => ["1.1.1.1"]) as unknown as ResolverLike["resolve4"],
      resolve6: (async () => { throw codedError("ETIMEOUT"); }) as ResolverLike["resolve6"],
      resolveMx: (async () => []) as ResolverLike["resolveMx"],
      resolveNs: (async () => ["ns.example.com"]) as ResolverLike["resolveNs"],
      resolveTxt: (async () => [["v=spf1 -all"]]) as ResolverLike["resolveTxt"],
      resolveCaa: (async () => []) as ResolverLike["resolveCaa"],
      cancel: () => undefined,
    });
    const result = await collectDns("example.com", { resolverFactory });
    expect(result.a).toEqual(["1.1.1.1"]);
    expect(result.aaaa).toEqual([]);
    expect(result.addresses).toEqual(["1.1.1.1"]);
    expect(result.families).toMatchObject({
      ipv4: { status: "ok", addresses: ["1.1.1.1"], error: null },
      ipv6: { status: "failed", addresses: [] },
    });
    expect(result._meta.status).toBe("partial");
    expect(result._meta.partial).toBe(true);
    expect(result._meta.errors).toEqual(expect.arrayContaining([expect.objectContaining({ probe: "AAAA" })]));
  });

  it("represents an all-family failure as failed without fabricating addresses", async () => {
    const resolverFactory: ResolverFactory = () => ({
      resolve4: (async () => { throw codedError("ESERVFAIL"); }) as ResolverLike["resolve4"],
      resolve6: (async () => { throw codedError("ETIMEOUT"); }) as ResolverLike["resolve6"],
      resolveMx: (async () => []) as ResolverLike["resolveMx"],
      resolveNs: (async () => []) as ResolverLike["resolveNs"],
      resolveTxt: (async () => { throw codedError("ESERVFAIL"); }) as ResolverLike["resolveTxt"],
      resolveCaa: (async () => []) as ResolverLike["resolveCaa"],
      cancel: () => undefined,
    });
    const result = await collectDns("example.com", { resolverFactory });
    expect(result.a).toEqual([]);
    expect(result.aaaa).toEqual([]);
    expect(result.families.ipv4.status).toBe("failed");
    expect(result.families.ipv6.status).toBe("failed");
    expect(result._meta.status).toBe("failed");
    expect(result._meta.partial).toBe(false);
  });
});

describe("mail record parsing", () => {
  it("parses enforcing and monitor-only DMARC policies", () => {
    expect(parseDmarcRecord("v=DMARC1; p=reject; pct=50")).toMatchObject({ valid: true, policy: "reject", pct: 50 });
    expect(summarizeDmarc(["v=DMARC1; p=none"])).toMatchObject({ status: "monitor", policy: "none" });
    expect(summarizeDmarc(["v=DMARC1; p=quarantine"])).toMatchObject({ status: "quarantine", policy: "quarantine" });
  });

  it("rejects malformed or duplicate DMARC records", () => {
    expect(parseDmarcRecord("v=DMARC1; p=invalid").valid).toBe(false);
    expect(summarizeDmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"]).status).toBe("invalid");
  });

  it("describes only the visible terminal SPF all mechanism", () => {
    expect(summarizeSpf(["v=spf1 include:_spf.example -all"])).toMatchObject({ status: "hardfail", allQualifier: "-" });
    expect(summarizeSpf(["v=spf1 ~all"])).toMatchObject({ status: "softfail", allQualifier: "~" });
    expect(summarizeSpf(["v=spf1 ?all"])).toMatchObject({ status: "neutral", allQualifier: "?" });
    expect(summarizeSpf(["v=spf1 +all"])).toMatchObject({ status: "permissive", allQualifier: "+" });
    expect(summarizeSpf(["v=spf1 mx"])).toMatchObject({ status: "incomplete" });
    expect(summarizeSpf(["v=spf1 -all include:_spf.example"])).toMatchObject({ status: "invalid" });
  });
});

describe("CAA, MTA-STS, TLS-RPT and SPF lookup evidence", () => {
  function resolverFor(answers: { txt?: Record<string, string[][] | Error>; caa?: Record<string, Array<Record<string, unknown>> | Error> }): ResolverFactory {
    const lookup = <T,>(table: Record<string, T | Error> | undefined, name: string, empty: T) => {
      const value = table?.[name];
      if (value instanceof Error) return Promise.reject(value);
      return Promise.resolve(value ?? empty);
    };
    return () => ({
      resolve4: (async () => ["1.1.1.1"]) as unknown as ResolverLike["resolve4"],
      resolve6: (async () => { throw codedError("ENODATA"); }) as ResolverLike["resolve6"],
      resolveMx: (async () => [{ exchange: "mx.example.com", priority: 10 }]) as ResolverLike["resolveMx"],
      resolveNs: (async () => ["ns.example.com"]) as ResolverLike["resolveNs"],
      resolveTxt: ((name: string) => lookup(answers.txt, name, [] as string[][])) as unknown as ResolverLike["resolveTxt"],
      resolveCaa: ((name: string) => lookup(answers.caa, name, [] as Array<Record<string, unknown>>)) as unknown as ResolverLike["resolveCaa"],
      cancel: () => undefined,
    });
  }

  it("lists the host and its parents as CAA candidates", async () => {
    const { caaCandidates } = await import("./dns");
    expect(caaCandidates("www.shop.example.com")).toEqual(["www.shop.example.com", "shop.example.com", "example.com"]);
    expect(caaCandidates("example.com")).toEqual(["example.com"]);
  });

  it("finds the inherited CAA policy at the closest parent", async () => {
    const result = await collectDns("www.example.com", { resolverFactory: resolverFor({ caa: { "example.com": [{ critical: 0, issue: "letsencrypt.org" }, { critical: 0, iodef: "mailto:sec@example.com" }] } }) });
    expect(result.caa).toMatchObject({ status: "present", domain: "example.com", issue: ["letsencrypt.org"], iodef: ["mailto:sec@example.com"] });
  });

  it("does not claim CAA absence when a closer lookup failed", async () => {
    const result = await collectDns("www.example.com", { resolverFactory: resolverFor({ caa: { "www.example.com": codedError("ESERVFAIL"), "example.com": [{ critical: 0, issue: "ca.example" }] } }) });
    expect(result.caa.status).toBe("unknown");
    expect(result._meta.errors.filter((error) => error.probe === "CAA")).toHaveLength(1);
  });

  it("recognizes MTA-STS and TLS-RPT records", async () => {
    const result = await collectDns("example.com", { resolverFactory: resolverFor({ txt: { "_mta-sts.example.com": [["v=STSv1; id=2026"]], "_smtp._tls.example.com": [["v=TLSRPTv1; rua=mailto:tls@example.com"]] } }) });
    expect(result.mtaSts).toEqual(["v=STSv1; id=2026"]);
    expect(result.tlsRpt).toEqual(["v=TLSRPTv1; rua=mailto:tls@example.com"]);
  });

  it("counts SPF lookups through includes and stops past the limit", async () => {
    const txt: Record<string, string[][]> = { "example.com": [["v=spf1 include:a.example include:b.example mx -all"]] };
    txt["a.example"] = [["v=spf1 include:c.example a ip4:192.0.2.1 ~all"]];
    txt["b.example"] = [["v=spf1 exists:%{i}.x.example -all"]];
    txt["c.example"] = [["v=spf1 ip4:198.51.100.0/24 -all"]];
    const result = await collectDns("example.com", { resolverFactory: resolverFor({ txt }) });
    expect(result.spfLookups).toMatchObject({ count: 6, exceeded: false, complete: true, includes: ["a.example", "b.example", "c.example"] });

    const heavy: Record<string, string[][]> = { "example.com": [["v=spf1 " + Array.from({ length: 6 }, (_, i) => "include:i" + i + ".example").join(" ") + " -all"]] };
    for (let i = 0; i < 6; i++) heavy["i" + i + ".example"] = [["v=spf1 a mx -all"]];
    const exceeded = await collectDns("example.com", { resolverFactory: resolverFor({ txt: heavy }) });
    expect(exceeded.spfLookups).toMatchObject({ exceeded: true });
    expect(exceeded.spfLookups!.count).toBeGreaterThan(10);
  });

  it("marks the SPF count incomplete when an include cannot be resolved", async () => {
    const result = await collectDns("example.com", { resolverFactory: resolverFor({ txt: { "example.com": [["v=spf1 include:gone.example -all"]], "gone.example": codedError("ESERVFAIL") } }) });
    expect(result.spfLookups).toMatchObject({ count: 1, complete: false });
  });
});
