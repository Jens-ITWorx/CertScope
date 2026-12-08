import { describe, expect, it } from "vitest";
import { decodeDsResponse, DS_TYPE, encodeDsQuery } from "./dnssec";

/** Builds a DNS response for the given query with optional DS answers. */
function response(query: Buffer, options: { rcode?: number; ad?: boolean; tc?: boolean; dsAnswers?: number; otherAnswers?: number }) {
  const header = Buffer.from(query.subarray(0, 12));
  const flags = 0x8000 | 0x0100 | 0x0080 | (options.ad ? 0x0020 : 0) | (options.tc ? 0x0200 : 0) | (options.rcode ?? 0);
  header.writeUInt16BE(flags, 2);
  const answers: Buffer[] = [];
  const answer = (type: number) => {
    const rdata = Buffer.from([0x12, 0x34, 13, 2, ...Buffer.alloc(32)]);
    const fixed = Buffer.alloc(10);
    fixed.writeUInt16BE(type, 0);
    fixed.writeUInt16BE(1, 2);
    fixed.writeUInt32BE(3600, 4);
    fixed.writeUInt16BE(rdata.length, 8);
    return Buffer.concat([Buffer.from([0xc0, 0x0c]), fixed, rdata]);
  };
  for (let i = 0; i < (options.dsAnswers ?? 0); i++) answers.push(answer(DS_TYPE));
  for (let i = 0; i < (options.otherAnswers ?? 0); i++) answers.push(answer(46));
  header.writeUInt16BE(answers.length, 6);
  header.writeUInt16BE(0, 10);
  const questionEnd = query.length - 11; // drop the OPT record
  return Buffer.concat([header, query.subarray(12, questionEnd), ...answers]);
}

describe("DNSSEC DS lookup over the wire", () => {
  it("encodes one DS question with RD, AD and an EDNS0 OPT carrying DO", () => {
    const query = encodeDsQuery("example.com.", 0xbeef);
    expect(query.readUInt16BE(0)).toBe(0xbeef);
    expect(query.readUInt16BE(2)).toBe(0x0120);
    expect(query.readUInt16BE(4)).toBe(1);
    expect(query.readUInt16BE(10)).toBe(1);
    expect(query.subarray(12, 25)).toEqual(Buffer.from([7, ...Buffer.from("example"), 3, ...Buffer.from("com"), 0]));
    expect(query.readUInt16BE(25)).toBe(DS_TYPE);
    expect(query.subarray(-11)).toEqual(Buffer.from([0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]));
  });

  it("reports a signed zone and whether the resolver validated it", () => {
    const query = encodeDsQuery("example.com", 7);
    expect(decodeDsResponse(response(query, { dsAnswers: 2, otherAnswers: 1, ad: true }), 7)).toMatchObject({ status: "signed", dsRecords: 2, validated: true });
    expect(decodeDsResponse(response(query, { dsAnswers: 1 }), 7)).toMatchObject({ status: "signed", validated: false });
  });

  it("reports an unsigned zone only on a clean NODATA answer", () => {
    const query = encodeDsQuery("example.com", 9);
    expect(decodeDsResponse(response(query, {}), 9).status).toBe("unsigned");
    expect(decodeDsResponse(response(query, { tc: true }), 9).status).toBe("unknown");
    expect(decodeDsResponse(response(query, { rcode: 2 }), 9)).toMatchObject({ status: "unknown", reason: expect.stringContaining("SERVFAIL") });
  });

  it("ignores responses for another query or garbage", () => {
    const query = encodeDsQuery("example.com", 11);
    expect(decodeDsResponse(response(query, { dsAnswers: 1 }), 12).status).toBe("unknown");
    expect(decodeDsResponse(Buffer.from([1, 2, 3]), 11).status).toBe("unknown");
    const truncated = response(query, { dsAnswers: 1 }).subarray(0, 40);
    expect(() => decodeDsResponse(truncated, 11)).not.toThrow();
  });
});

describe("DS query transport (loopback UDP server, no internet)", () => {
  async function withServer(reply: (query: Buffer) => Buffer | null, run: (port: number) => Promise<void>) {
    const dgram = await import("node:dgram");
    const server = dgram.createSocket("udp4");
    server.on("message", (message, remote) => {
      const answer = reply(message);
      if (answer) server.send(answer, remote.port, remote.address);
    });
    await new Promise<void>((resolve) => server.bind(0, "127.0.0.1", () => resolve()));
    try {
      await run((server.address() as { port: number }).port);
    } finally {
      server.close();
    }
  }

  it("sends the query to the resolver and decodes its DS answer", async () => {
    const { createDsQuery } = await import("./dnssec");
    await withServer((query) => response(query, { dsAnswers: 1, ad: true }), async (port) => {
      const result = await createDsQuery(() => ({ address: "127.0.0.1", port }))("example.com", Date.now() + 2_000);
      expect(result).toMatchObject({ status: "signed", dsRecords: 1, validated: true });
    });
  });

  it("reports unknown on timeout and when no resolver is configured", async () => {
    const { createDsQuery } = await import("./dnssec");
    await withServer(() => null, async (port) => {
      const result = await createDsQuery(() => ({ address: "127.0.0.1", port }))("example.com", Date.now() + 200);
      expect(result).toMatchObject({ status: "unknown", reason: expect.stringContaining("timed out") });
    });
    expect(await createDsQuery(() => null)("example.com", Date.now() + 1_000)).toMatchObject({ status: "unknown", reason: expect.stringContaining("No system resolver") });
  });

  it("stops immediately when the client disconnects", async () => {
    const { createDsQuery } = await import("./dnssec");
    const { InspectionAbortedError } = await import("./deadline");
    await withServer(() => null, async (port) => {
      const controller = new AbortController();
      const pending = createDsQuery(() => ({ address: "127.0.0.1", port }))("example.com", Date.now() + 2_000, controller.signal);
      controller.abort();
      await expect(pending).rejects.toBeInstanceOf(InspectionAbortedError);
    });
  });
});
