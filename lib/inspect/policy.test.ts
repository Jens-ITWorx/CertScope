import { Resolver } from "node:dns/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import { assertPublicAddress, normalizeHost, resolvePublicHostDetailed, validateResolvedAddresses } from "./policy";

describe("hostname policy",()=>{
  it("normalizes public hostnames",()=>expect(normalizeHost("Example.COM.")).toBe("example.com"));
  it("normalizes IDN input to its ASCII form",()=>expect(normalizeHost("münich.example")).toBe("xn--mnich-kva.example"));
  it("rejects oversized input before IDN conversion",()=>expect(()=>normalizeHost("a".repeat(254)+".example")).toThrow());
  it.each(["https://example.com","localhost","127.0.0.1","::1"])("rejects non-hostname input %s",(value)=>expect(()=>normalizeHost(value)).toThrow());
});

describe("address policy",()=>{
  it.each(["127.0.0.1","10.0.0.1","192.168.1.5","169.254.1.1","100.64.0.1","224.0.0.1","::1","fc00::1","fe80::1","::ffff:127.0.0.1"])("rejects non-public address %s",(value)=>expect(()=>assertPublicAddress(value)).toThrow());
  it.each(["1.1.1.1","8.8.8.8","2606:4700:4700::1111"])("accepts public unicast address %s",(value)=>expect(()=>assertPublicAddress(value)).not.toThrow());
  it("validates every resolved address before returning any candidate", () => {
    expect(() => validateResolvedAddresses(["1.1.1.1", "192.168.1.10"])).toThrow(/non-public address space/);
    expect(validateResolvedAddresses(["1.1.1.1", "1.1.1.1"])).toEqual(["1.1.1.1"]);
  });
});

describe("resolution of a redirect or probe target", () => {
  const coded = (code: string) => Object.assign(new Error(code), { code });
  const resolveWith = (ipv4: string[] | Error, ipv6: string[] | Error) => {
    const answer = (value: string[] | Error) => async () => { if (value instanceof Error) throw value; return value; };
    vi.spyOn(Resolver.prototype, "resolve4").mockImplementation(answer(ipv4) as never);
    vi.spyOn(Resolver.prototype, "resolve6").mockImplementation(answer(ipv6) as never);
  };
  afterEach(() => vi.restoreAllMocks());

  it("returns every public address of both families", async () => {
    resolveWith(["1.1.1.1"], ["2606:4700:4700::1111"]);
    expect(await resolvePublicHostDetailed("Example.com")).toMatchObject({ addresses: ["1.1.1.1", "2606:4700:4700::1111"], _meta: { status: "ok", errors: [] } });
  });

  it("refuses the whole target when one address of either family is not public", async () => {
    resolveWith(["1.1.1.1"], ["::1"]);
    await expect(resolvePublicHostDetailed("example.com")).rejects.toThrow(/non-public address space \(loopback\)/);
    resolveWith(["1.1.1.1", "169.254.169.254"], coded("ENODATA"));
    await expect(resolvePublicHostDetailed("example.com")).rejects.toThrow(/non-public address space \(linkLocal\)/);
  });

  it("continues with one family as partial evidence and stops without any address", async () => {
    resolveWith(["1.1.1.1"], coded("ESERVFAIL"));
    expect(await resolvePublicHostDetailed("example.com")).toMatchObject({ addresses: ["1.1.1.1"], _meta: { status: "partial", errors: [{ probe: "AAAA" }] } });
    resolveWith(coded("ENOTFOUND"), coded("ENODATA"));
    await expect(resolvePublicHostDetailed("example.com")).rejects.toThrow("Hostname did not resolve.");
  });

  it("never resolves something that is not a public hostname", async () => {
    resolveWith(["1.1.1.1"], ["2606:4700:4700::1111"]);
    await expect(resolvePublicHostDetailed("127.0.0.1")).rejects.toThrow();
    expect(Resolver.prototype.resolve4).not.toHaveBeenCalled();
  });
});
