import { describe, expect, it } from "vitest";
import { collectDns, dmarcParents, isAbsentDnsError, organizationalDmarc, parseDmarcRecord, selectDmarcRecords, summarizeDmarc, summarizeSpf, type ResolverFactory, type ResolverLike } from "./dns";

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

  it("reads SPF modifiers and repeated all mechanisms as receivers do", () => {
    expect(summarizeSpf(["v=spf1 mx -all exp=explain.example"])).toMatchObject({ status: "hardfail" });
    expect(summarizeSpf(["v=spf1 +all include:_spf.example"])).toMatchObject({ status: "permissive" });
    expect(summarizeSpf(["v=spf1 +all -all"])).toMatchObject({ status: "permissive" });
    expect(summarizeSpf(["v=spf1 all redirect=_spf.example"])).toMatchObject({ status: "permissive" });
    expect(summarizeSpf(["v=spf1 redirect=_spf.example"], { domain: "_spf.example", records: ["v=spf1 mx -all"] })).toMatchObject({ status: "hardfail", record: "v=spf1 redirect=_spf.example", reason: expect.stringContaining("_spf.example") });
    expect(summarizeSpf(["v=spf1 redirect=%{d}.example"])).toMatchObject({ status: "incomplete", reason: expect.stringContaining("could not be evaluated") });
  });

  it("ignores TXT records at _dmarc that are not DMARC records", () => {
    expect(selectDmarcRecords(["v=spf1 -all", "v=DMARC1; p=reject", "verification=1"])).toEqual(["v=DMARC1; p=reject"]);
    expect(selectDmarcRecords(["v=spf1 -all"])).toEqual([]);
    // A mistyped version is still worth reporting when nothing better exists.
    expect(selectDmarcRecords(["v=DMARC; p=reject"])).toEqual(["v=DMARC; p=reject"]);
  });

  it("applies the subdomain policy, test mode and the missing p default", () => {
    expect(summarizeDmarc(["v=DMARC1; p=reject; sp=none"])).toMatchObject({ status: "reject", policy: "reject", subdomainPolicy: "none" });
    expect(summarizeDmarc(["v=DMARC1; p=reject; sp=none"], { domain: "example.com", inherited: true })).toMatchObject({ status: "monitor", policy: "none", reason: expect.stringContaining("sp=none") });
    expect(summarizeDmarc(["v=DMARC1; p=reject; t=y"]).status).toBe("quarantine");
    expect(summarizeDmarc(["v=DMARC1; p=quarantine; t=y"]).status).toBe("monitor");
    expect(summarizeDmarc(["v=DMARC1; rua=mailto:dmarc@example.com"])).toMatchObject({ status: "monitor", policy: "none" });
    expect(summarizeDmarc(["v=DMARC1"]).status).toBe("invalid");
  });

  it("finds the organizational domain with the RFC 9989 tree walk", () => {
    expect(dmarcParents("mail.shop.example.com")).toEqual(["shop.example.com", "example.com", "com"]);
    expect(dmarcParents("a.b.c.d.e.f.g.h.i.example.com")).toHaveLength(7);
    const own = ["v=DMARC1; p=reject"];
    expect(organizationalDmarc([{ domain: "shop.example.com", records: ["v=DMARC1; p=none"] }, { domain: "example.com", records: own }, { domain: "com", records: [] }])?.domain).toBe("example.com");
    expect(organizationalDmarc([{ domain: "shop.example.com", records: ["v=DMARC1; p=none; psd=n"] }, { domain: "example.com", records: own }])?.domain).toBe("shop.example.com");
    expect(organizationalDmarc([{ domain: "example.gov", records: own }, { domain: "gov", records: ["v=DMARC1; p=reject; psd=y"] }])?.domain).toBe("example.gov");
    expect(organizationalDmarc([{ domain: "example.com", records: [...own, "v=DMARC1; p=none"] }])).toBeNull();
  });
});

describe("CAA, MTA-STS, TLS-RPT and SPF lookup evidence", () => {
  function resolverFor(answers: { txt?: Record<string, string[][] | Error>; caa?: Record<string, Array<Record<string, unknown>> | Error>; cname?: string[] | Error }): ResolverFactory {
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
      resolveCname: () => answers.cname instanceof Error ? Promise.reject(answers.cname) : Promise.resolve(answers.cname ?? []),
      cancel: () => undefined,
    });
  }

  it("inherits the DMARC policy of the organizational domain", async () => {
    const inherited = await collectDns("mail.example.com", { resolverFactory: resolverFor({ txt: { "_dmarc.example.com": [["v=DMARC1; p=reject; sp=quarantine"]] } }) });
    expect(inherited.dmarc).toEqual([]);
    expect(inherited.dmarcPosture).toMatchObject({ status: "quarantine", domain: "example.com", inherited: true });
    const own = await collectDns("mail.example.com", { resolverFactory: resolverFor({ txt: { "_dmarc.mail.example.com": [["v=DMARC1; p=none"]], "_dmarc.example.com": [["v=DMARC1; p=reject"]] } }) });
    expect(own.dmarcPosture).toMatchObject({ status: "monitor", domain: "mail.example.com", inherited: false });
  });

  it("does not claim a missing DMARC policy when a parent lookup failed", async () => {
    const result = await collectDns("mail.example.com", { resolverFactory: resolverFor({ txt: { "_dmarc.example.com": codedError("ESERVFAIL") } }) });
    expect(result._meta.errors.map((error) => error.probe)).toEqual(["DMARC"]);
    const irrelevant = await collectDns("example.com", { resolverFactory: resolverFor({ txt: { "_dmarc.com": codedError("ESERVFAIL") } }) });
    expect(irrelevant._meta.errors).toEqual([]);
  });

  it("follows redirect= to the SPF policy that applies", async () => {
    const result = await collectDns("example.com", { resolverFactory: resolverFor({ txt: { "example.com": [["v=spf1 redirect=a.example"]], "a.example": [["v=spf1 redirect=b.example"]], "b.example": [["v=spf1 mx ~all"]] } }) });
    expect(result.spfPosture).toMatchObject({ status: "softfail", record: "v=spf1 redirect=a.example" });
    expect(result.spfLookups).toMatchObject({ count: 3, complete: true });
    const loop = await collectDns("example.com", { resolverFactory: resolverFor({ txt: { "example.com": [["v=spf1 redirect=a.example"]], "a.example": [["v=spf1 redirect=a.example"]] } }) });
    expect(loop.spfPosture.status).toBe("incomplete");
  });

  it("records the alias target and reports a failed alias lookup", async () => {
    expect((await collectDns("www.example.com", { resolverFactory: resolverFor({ cname: ["example.com"] }) })).cname).toEqual(["example.com"]);
    const failed = await collectDns("www.example.com", { resolverFactory: resolverFor({ cname: codedError("ESERVFAIL") }) });
    expect(failed._meta.errors.map((error) => error.probe)).toEqual(["CNAME"]);
  });

  it("lists the host and its parents as CAA candidates", async () => {
    const { caaCandidates } = await import("./dns");
    expect(caaCandidates("www.shop.example.com")).toEqual(["www.shop.example.com", "shop.example.com", "example.com"]);
    expect(caaCandidates("example.com")).toEqual(["example.com"]);
  });

  it("finds the inherited CAA policy at the closest parent", async () => {
    const result = await collectDns("www.example.com", { resolverFactory: resolverFor({ caa: { "example.com": [{ critical: 0, issue: "letsencrypt.org" }, { critical: 0, iodef: "mailto:sec@example.com" }] } }) });
    expect(result.caa).toMatchObject({ status: "present", domain: "example.com", issue: ["letsencrypt.org"], iodef: ["mailto:sec@example.com"] });
  });

  it("reads CAA properties from every Node.js answer shape", async () => {
    const result = await collectDns("example.com", { resolverFactory: resolverFor({ caa: { "example.com": [{ critical: 0, type: "CAA", issue: "letsencrypt.org" }, { critical: 0, type: "CAA", issuewild: ";" }] } }) });
    expect(result.caa).toMatchObject({ status: "present", issue: ["letsencrypt.org"], issuewild: [";"] });
    expect(result.caa.records.map((record) => record.tag)).toEqual(["issue", "issuewild"]);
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
