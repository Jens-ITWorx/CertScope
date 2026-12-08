import dgram from "node:dgram";
import { randomInt } from "node:crypto";
import { isIP } from "node:net";
import { Resolver } from "node:dns/promises";
import { InspectionAbortedError, onAbort, remainingMs } from "./deadline";

/**
 * Minimal DNS wire client for one question: is there a DS record for this zone?
 * c-ares (node:dns) cannot query DS or report the AD bit, so CertScope sends a
 * single UDP query with EDNS0 DO=1 to the system resolver it already uses. The
 * target is the configured resolver, never the inspected host, so this adds no
 * new outbound destination.
 */
export const DS_TYPE = 43;
export type DnssecStatus = "signed" | "unsigned" | "unknown";
export type DnssecEvidence = {
  status: DnssecStatus;
  /** DS records returned by the parent zone. */
  dsRecords: number;
  /** The resolver set AD (authenticated data); null when unknown. */
  validated: boolean | null;
  reason: string;
};

export function encodeDsQuery(name: string, id: number) {
  const labels = name.replace(/\.$/, "").split(".").filter(Boolean);
  const question = Buffer.concat([
    ...labels.map((label) => Buffer.concat([Buffer.from([label.length]), Buffer.from(label, "ascii")])),
    Buffer.from([0, 0, DS_TYPE, 0, 1]),
  ]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0120, 2); // RD + AD (RFC 6840: ask for the AD bit)
  header.writeUInt16BE(1, 4); // QDCOUNT
  header.writeUInt16BE(1, 10); // ARCOUNT (OPT)
  // EDNS0 OPT: root name, type 41, UDP size 1232, DO bit set.
  const opt = Buffer.from([0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
  return Buffer.concat([header, question, opt]);
}

function skipName(packet: Buffer, offset: number) {
  let cursor = offset;
  for (let guard = 0; guard < 128; guard++) {
    if (cursor >= packet.length) throw new Error("truncated name");
    const length = packet[cursor];
    if ((length & 0xc0) === 0xc0) return cursor + 2;
    if (length === 0) return cursor + 1;
    cursor += length + 1;
  }
  throw new Error("name too long");
}

export function decodeDsResponse(packet: Buffer, id: number): DnssecEvidence {
  if (packet.length < 12 || packet.readUInt16BE(0) !== id) return { status: "unknown", dsRecords: 0, validated: null, reason: "The resolver response did not match the query." };
  const flags = packet.readUInt16BE(2);
  const rcode = flags & 0x000f;
  const truncated = (flags & 0x0200) !== 0;
  const authenticated = (flags & 0x0020) !== 0;
  if (rcode !== 0) return { status: "unknown", dsRecords: 0, validated: null, reason: rcode === 2 ? "The resolver returned SERVFAIL (which can also indicate a broken DNSSEC chain)." : "The resolver returned response code " + rcode + "." };
  const questions = packet.readUInt16BE(4);
  const answers = packet.readUInt16BE(6);
  let offset = 12;
  for (let index = 0; index < questions; index++) offset = skipName(packet, offset) + 4;
  let dsRecords = 0;
  for (let index = 0; index < answers; index++) {
    offset = skipName(packet, offset);
    if (offset + 10 > packet.length) break;
    const type = packet.readUInt16BE(offset);
    const length = packet.readUInt16BE(offset + 8);
    if (type === DS_TYPE) dsRecords += 1;
    offset += 10 + length;
  }
  if (dsRecords > 0) return { status: "signed", dsRecords, validated: authenticated, reason: authenticated ? "The parent publishes DS records and the resolver validated the answer." : "The parent publishes DS records; the resolver did not report validation." };
  if (truncated) return { status: "unknown", dsRecords: 0, validated: null, reason: "The resolver response was truncated." };
  return { status: "unsigned", dsRecords: 0, validated: authenticated, reason: "The parent zone publishes no DS record, so the zone is not DNSSEC-signed." };
}

function resolverEndpoint(): { address: string; port: number } | null {
  const server = new Resolver().getServers()[0];
  if (!server) return null;
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(server);
  if (bracketed) return { address: bracketed[1], port: Number(bracketed[2] ?? 53) };
  if (isIP(server)) return { address: server, port: 53 };
  const [address, port] = server.split(":");
  return isIP(address) ? { address, port: Number(port ?? 53) } : null;
}

export type DsQuery = (zone: string, deadline: number, signal?: AbortSignal) => Promise<DnssecEvidence>;

export type ResolverEndpoint = { address: string; port: number };

/** `endpoint` defaults to the first system resolver; tests pass a loopback server. */
export const createDsQuery = (endpointFor: () => ResolverEndpoint | null = resolverEndpoint): DsQuery => (zone, deadline, signal) => new Promise((resolve, reject) => {
  const endpoint = endpointFor();
  const budget = Math.min(2_500, remainingMs(deadline));
  if (!endpoint || !budget) {
    resolve({ status: "unknown", dsRecords: 0, validated: null, reason: endpoint ? "The DNS budget was exhausted." : "No system resolver is configured." });
    return;
  }
  const id = randomInt(0, 0x10000);
  const socket = dgram.createSocket(isIP(endpoint.address) === 6 ? "udp6" : "udp4");
  let settled = false;
  const finish = (callback: () => void) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    disposeAbort();
    socket.close();
    callback();
  };
  const timer = setTimeout(() => finish(() => resolve({ status: "unknown", dsRecords: 0, validated: null, reason: "The DS query timed out." })), budget);
  const disposeAbort = onAbort(signal, () => finish(() => reject(new InspectionAbortedError())));
  socket.on("error", () => finish(() => resolve({ status: "unknown", dsRecords: 0, validated: null, reason: "The DS query failed." })));
  socket.on("message", (message, remote) => {
    if (remote.address !== endpoint.address && !remote.address.endsWith(endpoint.address)) return;
    finish(() => resolve(decodeDsResponse(message, id)));
  });
  socket.send(encodeDsQuery(zone, id), endpoint.port, endpoint.address);
});

export const queryDs: DsQuery = createDsQuery();
