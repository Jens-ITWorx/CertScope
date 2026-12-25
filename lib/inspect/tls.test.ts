import { describe, expect, it } from "vitest";
import { EventEmitter } from "node:events";
import tls from "node:tls";
import { certificateDaysRemaining } from "./tls";
import { collectTls, TLS_MAX_ADDRESS_ATTEMPTS, type TlsConnector } from "./tls";

describe("TLS certificate date handling", () => {
  it("returns whole days remaining from a supplied clock", () => {
    const now = Date.parse("2026-01-01T12:00:00.000Z");
    expect(certificateDaysRemaining("Jan 11 12:00:00 2026 GMT", now)).toBe(10);
    expect(certificateDaysRemaining("Dec 31 12:00:00 2025 GMT", now)).toBe(-1);
  });

  it("does not turn an invalid certificate date into a score deduction", () => {
    expect(certificateDaysRemaining("not-a-certificate-date", Date.now())).toBeNull();
    expect(certificateDaysRemaining(null, Date.now())).toBeNull();
  });

  it("tries the next validated address after a failed TLS connection", async () => {
    const attempted: string[] = [];
    const connect: TlsConnector = ((options) => {
      const address = String(options.host);
      if (options.maxVersion !== "TLSv1.1") attempted.push(address);
      const socket = new EventEmitter() as EventEmitter & {
        authorized: boolean;
        authorizationError: null;
        getPeerCertificate: () => Record<string, unknown>;
        getProtocol: () => string;
        destroy: () => void;
      };
      socket.destroy = () => undefined;
      if (address === "1.1.1.1") {
        queueMicrotask(() => socket.emit("error", Object.assign(new Error("refused"), { code: "ECONNREFUSED" })));
      } else {
        socket.authorized = true;
        socket.authorizationError = null;
        socket.getProtocol = () => "TLSv1.3";
        socket.getPeerCertificate = () => ({
          subject: { CN: "example.com" },
          issuer: { CN: "Example CA" },
          subjectaltname: "DNS:example.com",
          valid_from: "Jan 01 00:00:00 2026 GMT",
          valid_to: "Jan 01 00:00:00 2027 GMT",
          fingerprint256: "AA:BB",
        });
        queueMicrotask(() => socket.emit("secureConnect"));
      }
      return socket as unknown as ReturnType<typeof tls.connect>;
    }) as TlsConnector;

    const result = await collectTls("example.com", ["1.1.1.1", "2.2.2.2"], { connect, now: Date.parse("2026-06-01T00:00:00Z") });
    expect(result).toMatchObject({ address: "2.2.2.2", protocol: "TLSv1.3", hostnameValid: true, authorized: true });
    expect(attempted).toEqual(["1.1.1.1", "2.2.2.2"]);
    expect(result.attempts).toEqual([{ address: "1.1.1.1", error: "TLS probe failed (ECONNREFUSED).", code: "ECONNREFUSED" }]);
    expect(result._meta).toMatchObject({ status: "partial" });
    expect(result.endpoints).toHaveLength(2);
  });

  const failingConnector = (codes: Record<string, string>): TlsConnector => ((options) => {
    const socket = new EventEmitter() as EventEmitter & { destroy: () => void };
    socket.destroy = () => undefined;
    const code = codes[String(options.host)];
    queueMicrotask(() => socket.emit("error", Object.assign(new Error(code), { code })));
    return socket as unknown as ReturnType<typeof tls.connect>;
  }) as TlsConnector;

  it("observes a refused port 443 when every address refuses", async () => {
    const result = await collectTls("example.com", ["1.1.1.1", "2606:4700::1"], {
      connect: failingConnector({ "1.1.1.1": "ECONNREFUSED", "2606:4700::1": "ENETUNREACH" }),
      deadline: Date.now() + 1_000,
    });
    expect(result).toMatchObject({ refused: true, error: "Every address reachable from this inspector refused connections on port 443.", _meta: { status: "failed" } });
  });

  it("withholds a host-wide refusal when the address limit leaves an endpoint untested", async () => {
    const addresses = Array.from({ length: TLS_MAX_ADDRESS_ATTEMPTS + 1 }, (_, index) => `1.1.1.${index + 1}`);
    const result = await collectTls("example.com", addresses, {
      connect: failingConnector(Object.fromEntries(addresses.map((address) => [address, "ECONNREFUSED"]))),
    });
    expect(result.attempts).toHaveLength(TLS_MAX_ADDRESS_ATTEMPTS);
    expect(result).toMatchObject({ refused: false, _meta: { status: "failed" } });
  });

  it("does not claim refusal when any address failed for an inconclusive reason", async () => {
    for (const other of ["ETIMEDOUT", "ECONNRESET", "EPROTO"]) {
      const result = await collectTls("example.com", ["1.1.1.1", "2.2.2.2"], {
        connect: failingConnector({ "1.1.1.1": "ECONNREFUSED", "2.2.2.2": other }),
        deadline: Date.now() + 1_000,
      });
      expect(result.refused).toBe(false);
    }
    const unreachableOnly = await collectTls("example.com", ["2606:4700::1"], {
      connect: failingConnector({ "2606:4700::1": "ENETUNREACH" }),
      deadline: Date.now() + 1_000,
    });
    expect(unreachableOnly.refused).toBe(false);
  });

  it("reports certificates that are not yet valid", async () => {
    const connect: TlsConnector = (() => {
      const socket = new EventEmitter() as EventEmitter & {
        authorized: boolean;
        authorizationError: null;
        getPeerCertificate: () => Record<string, unknown>;
        getProtocol: () => string;
        destroy: () => void;
      };
      socket.authorized = true;
      socket.authorizationError = null;
      socket.getProtocol = () => "TLSv1.3";
      socket.getPeerCertificate = () => ({
        subjectaltname: "DNS:example.com",
        valid_from: "Jul 01 00:00:00 2026 GMT",
        valid_to: "Jan 01 00:00:00 2027 GMT",
      });
      socket.destroy = () => undefined;
      queueMicrotask(() => socket.emit("secureConnect"));
      return socket as unknown as ReturnType<typeof tls.connect>;
    }) as TlsConnector;
    const result = await collectTls("example.com", ["2.2.2.2"], { connect, now: Date.parse("2026-06-01T00:00:00Z") });
    expect(result.notYetValid).toBe(true);
    expect(result.daysRemaining).toBe(214);
  });

  it("marks malformed or inverted certificate validity dates", async () => {
    const connect: TlsConnector = (() => {
      const socket = new EventEmitter() as EventEmitter & {
        authorized: boolean;
        authorizationError: null;
        getPeerCertificate: () => Record<string, unknown>;
        getProtocol: () => string;
        destroy: () => void;
      };
      socket.authorized = true;
      socket.authorizationError = null;
      socket.getProtocol = () => "TLSv1.3";
      socket.getPeerCertificate = () => ({
        subjectaltname: "DNS:example.com",
        valid_from: "Jan 02 00:00:00 2026 GMT",
        valid_to: "Jan 01 00:00:00 2026 GMT",
      });
      socket.destroy = () => undefined;
      queueMicrotask(() => socket.emit("secureConnect"));
      return socket as unknown as ReturnType<typeof tls.connect>;
    }) as TlsConnector;
    const result = await collectTls("example.com", ["2.2.2.2"], { connect, now: Date.parse("2026-01-01T00:00:00Z") });
    expect(result).toMatchObject({ validityDatesValid: false, daysRemaining: 0 });
  });

  it("marks an exhausted address set as a failed collector", async () => {
    const connect: TlsConnector = (() => {
      const socket = new EventEmitter() as EventEmitter & { destroy: () => void };
      socket.destroy = () => undefined;
      queueMicrotask(() => socket.emit("error", Object.assign(new Error("unreachable"), { code: "ETIMEDOUT" })));
      return socket as unknown as ReturnType<typeof tls.connect>;
    }) as TlsConnector;
    const result = await collectTls("example.com", ["2.2.2.2"], { connect, deadline: Date.now() + 1_000 });
    expect(result._meta).toMatchObject({ status: "failed" });
  });
});

describe("certificate consistency across addresses", () => {
  const certFor: Record<string, { fingerprint: string; validTo: string; authorized: boolean }> = {
    "1.1.1.1": { fingerprint: "AA", validTo: "Jan 01 00:00:00 2027 GMT", authorized: true },
    "2.2.2.2": { fingerprint: "AA", validTo: "Jan 01 00:00:00 2027 GMT", authorized: true },
    "3.3.3.3": { fingerprint: "BB", validTo: "Jan 01 00:00:00 2026 GMT", authorized: true },
    "4.4.4.4": { fingerprint: "CC", validTo: "Jan 01 00:00:00 2027 GMT", authorized: true },
  };
  const connect: TlsConnector = ((options) => {
    const address = String(options.host);
    const cert = certFor[address];
    const socket = new EventEmitter() as EventEmitter & Record<string, unknown>;
    socket.destroy = () => undefined;
    if (!cert) {
      queueMicrotask(() => socket.emit("error", Object.assign(new Error("timeout"), { code: "ETIMEDOUT" })));
      return socket as unknown as ReturnType<typeof tls.connect>;
    }
    socket.authorized = cert.authorized;
    socket.authorizationError = null;
    socket.getProtocol = () => "TLSv1.3";
    socket.getPeerCertificate = () => ({ subject: { CN: "example.com" }, subjectaltname: "DNS:example.com", valid_from: "Jan 01 00:00:00 2025 GMT", valid_to: cert.validTo, fingerprint256: cert.fingerprint });
    queueMicrotask(() => socket.emit("secureConnect"));
    return socket as unknown as ReturnType<typeof tls.connect>;
  }) as TlsConnector;
  const now = Date.parse("2026-06-01T00:00:00Z");

  it("records every address and flags an endpoint with an expired certificate", async () => {
    const result = await collectTls("example.com", ["1.1.1.1", "2.2.2.2", "3.3.3.3", "9.9.9.9"], { connect, now, deadline: Date.now() + 2_000 });
    expect(result.address).toBe("1.1.1.1");
    expect(result.endpointsCompared).toBe(3);
    expect(result.certificatesIdentical).toBe(false);
    expect(result.invalidEndpoints).toEqual(["3.3.3.3: expired"]);
    expect(result.endpoints).toContainEqual({ address: "9.9.9.9", error: "TLS probe failed (ETIMEDOUT).", code: "ETIMEDOUT" });
    expect(result._meta).toEqual({ status: "partial", errors: [{ probe: "TLS", message: "9.9.9.9: TLS probe failed (ETIMEDOUT)." }] });
  });

  it("reports identical certificates and no invalid endpoints for a consistent pool", async () => {
    const result = await collectTls("example.com", ["1.1.1.1", "2.2.2.2"], { connect, now, deadline: Date.now() + 2_000 });
    expect(result).toMatchObject({ endpointsCompared: 2, certificatesIdentical: true, invalidEndpoints: [] });
    expect(result._meta).toEqual({ status: "ok", errors: [] });
  });

  it("leaves comparison undecided with a single address", async () => {
    const result = await collectTls("example.com", ["4.4.4.4"], { connect, now, deadline: Date.now() + 2_000 });
    expect(result).toMatchObject({ endpointsCompared: 1, certificatesIdentical: null });
  });
});

describe("legacy protocol, cipher, key and chain evidence", () => {
  const leaf = { subject: { CN: "example.com" }, subjectaltname: "DNS:example.com", valid_from: "Jan 01 00:00:00 2025 GMT", valid_to: "Jan 01 00:00:00 2027 GMT", fingerprint256: "AA", bits: 2048, modulus: "C0FFEE", exponent: "0x10001" } as Record<string, unknown>;
  const intermediate = { subject: { CN: "Example Intermediate" }, fingerprint256: "BB" } as Record<string, unknown>;
  const root = { subject: { O: "Example Root" }, fingerprint256: "CC" } as Record<string, unknown>;
  leaf.issuerCertificate = intermediate;
  intermediate.issuerCertificate = root;
  root.issuerCertificate = root;
  const connector = (legacy: "accept" | "refuse"): TlsConnector => ((options) => {
    const socket = new EventEmitter() as EventEmitter & Record<string, unknown>;
    socket.destroy = () => undefined;
    if (options.maxVersion === "TLSv1.1") {
      socket.getProtocol = () => "TLSv1";
      queueMicrotask(() => legacy === "accept" ? socket.emit("secureConnect") : socket.emit("error", Object.assign(new Error("alert"), { code: "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION" })));
      return socket as unknown as ReturnType<typeof tls.connect>;
    }
    expect(options.ALPNProtocols).toEqual(["h2", "http/1.1"]);
    socket.authorized = true;
    socket.authorizationError = null;
    socket.alpnProtocol = "h2";
    socket.getProtocol = () => "TLSv1.3";
    socket.getCipher = () => ({ name: "TLS_AES_128_GCM_SHA256", standardName: "TLS_AES_128_GCM_SHA256", version: "TLSv1.3" });
    socket.getPeerCertificate = () => leaf;
    queueMicrotask(() => socket.emit("secureConnect"));
    return socket as unknown as ReturnType<typeof tls.connect>;
  }) as TlsConnector;
  const now = Date.parse("2026-06-01T00:00:00Z");

  it("records cipher, ALPN, key and the served chain", async () => {
    const result = await collectTls("example.com", ["1.1.1.1"], { connect: connector("refuse"), now, deadline: Date.now() + 2_000 });
    expect(result).toMatchObject({
      cipher: { name: "TLS_AES_128_GCM_SHA256", version: "TLSv1.3" },
      alpn: "h2",
      key: { type: "RSA", bits: 2048, curve: null },
      chain: ["example.com", "Example Intermediate", "Example Root"],
      legacyProtocols: { status: "not-accepted", protocol: null },
    });
  });

  it("reports legacy TLS only when the server completes the handshake", async () => {
    const result = await collectTls("example.com", ["1.1.1.1"], { connect: connector("accept"), now, deadline: Date.now() + 2_000 });
    expect(result.legacyProtocols).toEqual({ status: "accepted", protocol: "TLSv1" });
  });

  const modernRejected = (code: string, legacy: "accept" | "refuse", probed: string[] = []): TlsConnector => ((options) => {
    if (options.maxVersion === "TLSv1.1") {
      probed.push(String(options.host));
      return connector(legacy)(options);
    }
    const socket = new EventEmitter() as EventEmitter & Record<string, unknown>;
    socket.destroy = () => undefined;
    queueMicrotask(() => socket.emit("error", Object.assign(new Error(code), { code })));
    return socket as unknown as ReturnType<typeof tls.connect>;
  }) as TlsConnector;

  it.each(["ERR_SSL_UNSUPPORTED_PROTOCOL", "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION", "EPROTO", "ECONNRESET"])("recognizes a legacy-only server behind %s", async (code) => {
    const result = await collectTls("example.com", ["1.1.1.1"], { connect: modernRejected(code, "accept"), now, deadline: Date.now() + 2_000 });
    expect(result).toMatchObject({ address: "1.1.1.1", legacyOnly: true, refused: false, protocol: "TLSv1", legacyProtocols: { status: "accepted" }, _meta: { status: "partial" } });
    expect(result.authorized).toBeUndefined();
  });

  it("keeps a rejected handshake inconclusive when legacy TLS is refused too", async () => {
    const result = await collectTls("example.com", ["1.1.1.1"], { connect: modernRejected("ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION", "refuse"), now, deadline: Date.now() + 2_000 });
    expect(result).toMatchObject({ refused: false, _meta: { status: "failed" } });
    expect(result.legacyOnly).toBeUndefined();
  });

  it("does not offer legacy TLS to addresses that never answered at TLS level", async () => {
    const probed: string[] = [];
    for (const code of ["ECONNREFUSED", "ETIMEDOUT", "EHOSTUNREACH"]) {
      await collectTls("example.com", ["1.1.1.1"], { connect: modernRejected(code, "accept", probed), now, deadline: Date.now() + 2_000 });
    }
    expect(probed).toEqual([]);
  });

  it("can skip the legacy probe", async () => {
    const result = await collectTls("example.com", ["1.1.1.1"], { connect: connector("accept"), now, deadline: Date.now() + 2_000, legacyProbe: false });
    expect(result.legacyProtocols).toBeNull();
  });
});

describe("TLS reachability from the inspector", () => {
  const now = Date.parse("2026-06-01T00:00:00Z");
  /** Fails each address with its queued codes, in order, then completes a valid handshake. */
  const scripted = (plan: Record<string, string[]>, handshakes: string[] = []): TlsConnector => ((options) => {
    const address = String(options.host);
    const socket = new EventEmitter() as EventEmitter & Record<string, unknown>;
    socket.destroy = () => undefined;
    socket.setTimeout = () => undefined;
    const code = options.maxVersion === "TLSv1.1" ? "EPROTO" : plan[address]?.shift();
    if (code) {
      queueMicrotask(() => socket.emit("error", Object.assign(new Error(code), { code })));
    } else {
      handshakes.push(address);
      Object.assign(socket, {
        authorized: true,
        authorizationError: null,
        getProtocol: () => "TLSv1.3",
        getPeerCertificate: () => ({ subject: { CN: "example.com" }, issuer: { CN: "Example CA" }, subjectaltname: "DNS:example.com", valid_from: "Jan 01 00:00:00 2026 GMT", valid_to: "Jan 01 00:00:00 2027 GMT", fingerprint256: "AA:BB" }),
      });
      queueMicrotask(() => socket.emit("secureConnect"));
    }
    return socket as unknown as ReturnType<typeof tls.connect>;
  }) as TlsConnector;

  it("does not call a report partial for IPv6 addresses the inspector has no route to", async () => {
    const result = await collectTls("example.com", ["1.1.1.1", "2606:4700::1"], { connect: scripted({ "2606:4700::1": ["ENETUNREACH"] }), now, deadline: Date.now() + 2_000 });
    expect(result._meta).toEqual({ status: "ok", errors: [] });
    expect(result.endpoints).toContainEqual({ address: "2606:4700::1", error: "TLS probe failed (ENETUNREACH).", code: "ENETUNREACH" });
  });

  it("still reports an unreachable IPv4 address as incomplete evidence", async () => {
    const result = await collectTls("example.com", ["1.1.1.1", "2.2.2.2"], { connect: scripted({ "2.2.2.2": ["EHOSTUNREACH"] }), now, deadline: Date.now() + 2_000 });
    expect(result._meta).toMatchObject({ status: "partial" });
  });

  it("tries an address once more after a connection reset", async () => {
    const handshakes: string[] = [];
    const result = await collectTls("example.com", ["1.1.1.1"], { connect: scripted({ "1.1.1.1": ["ECONNRESET"] }, handshakes), now, deadline: Date.now() + 2_000 });
    expect(result).toMatchObject({ address: "1.1.1.1", authorized: true, attempts: [] });
    expect(handshakes).toEqual(["1.1.1.1"]);
  });

  it("gives up on an address after a second reset", async () => {
    const result = await collectTls("example.com", ["1.1.1.1"], { connect: scripted({ "1.1.1.1": ["ECONNRESET", "ECONNRESET"] }), now, deadline: Date.now() + 2_000 });
    expect(result._meta).toMatchObject({ status: "failed" });
  });
});
