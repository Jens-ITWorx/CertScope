import { isIPv6 } from "node:net";
import tls from "node:tls";
import { createDeadline, InspectionAbortedError, onAbort, remainingMs, throwIfAborted, timeoutError } from "./deadline";
import { validateResolvedAddresses } from "./policy";
import type { TlsAttempt, TlsEvidence } from "./evidence";

export const TLS_TIMEOUT_MS = 5_000;
export const TLS_TOTAL_TIMEOUT_MS = 8_000;
export const TLS_MAX_ADDRESS_ATTEMPTS = 6;
const DAY_MS = 86_400_000;

type TlsError = { probe: "TLS"; message: string };
type TlsSocket = ReturnType<typeof tls.connect>;
export type TlsConnectOptions = tls.ConnectionOptions;
export type TlsConnector = (options: TlsConnectOptions) => TlsSocket;

export interface TlsCollectionOptions {
  connect?: TlsConnector;
  now?: number;
  deadline?: number;
  signal?: AbortSignal;
  /** Offer TLS 1.0/1.1 to the primary address (default true). */
  legacyProbe?: boolean;
}

/** A refused connection is an observation that nothing accepts TLS on port 443. */
const REFUSED_CODE = "ECONNREFUSED";
/**
 * Local routing failures (commonly IPv6 from an IPv4-only container) say
 * nothing about the target, so they neither prove nor disprove refusal.
 */
const LOCAL_PATH_CODES = new Set(["ENETUNREACH", "EHOSTUNREACH", "EADDRNOTAVAIL"]);
/** How a server that lacks TLS 1.2 and 1.3 turns down a modern handshake: an alert, an old ServerHello or a reset. */
const HANDSHAKE_REJECTION = /^(?:ERR_SSL_\w+|EPROTO|ECONNRESET)$/;

function failure(message: string, attempts: TlsAttempt[], refused: boolean): TlsEvidence {
  const errors: TlsError[] = [{ probe: "TLS", message }];
  return { error: message, attempts, refused, _meta: { status: "failed", errors } };
}

function errorCode(error: unknown) {
  const code = typeof error === "object" && error !== null && "code" in error
    ? String((error as { code?: unknown }).code ?? "")
    : "";
  return code || null;
}

function errorMessage(error: unknown) {
  const code = errorCode(error);
  return code ? "TLS probe failed (" + code + ")." : "TLS probe failed.";
}

/**
 * Port 443 is only reported as refusing when every eligible address was tried,
 * at least one actively refused, and none failed for a reason that could hide
 * a working TLS service (timeouts, resets, handshake errors).
 */
export function connectionRefusedOnAllAddresses(attempts: TlsAttempt[], eligibleAddresses: number) {
  return eligibleAddresses > 0
    && attempts.length === eligibleAddresses
    && attempts.some((attempt) => attempt.code === REFUSED_CODE)
    && attempts.every((attempt) => attempt.code === REFUSED_CODE || LOCAL_PATH_CODES.has(attempt.code ?? ""));
}

export function certificateDaysRemaining(validTo: string | null | undefined, now = Date.now()) {
  if (!validTo) return null;
  const timestamp = Date.parse(validTo);
  if (!Number.isFinite(timestamp)) return null;
  return Math.floor((timestamp - now) / DAY_MS);
}

function certificateNotYetValid(validFrom: string | null | undefined, now: number) {
  if (!validFrom) return null;
  const timestamp = Date.parse(validFrom);
  return Number.isFinite(timestamp) ? timestamp > now : null;
}

function certificateValidityDatesValid(validFrom: string | null | undefined, validTo: string | null | undefined) {
  if (!validFrom || !validTo) return false;
  const from = Date.parse(validFrom);
  const to = Date.parse(validTo);
  return Number.isFinite(from) && Number.isFinite(to) && from <= to;
}

function cipherSummary(socket: TlsSocket) {
  const cipher = typeof socket.getCipher === "function" ? socket.getCipher() : null;
  return cipher ? { name: cipher.standardName ?? cipher.name, version: cipher.version } : null;
}

export type KeySummary = { type: "RSA" | "EC" | "unknown"; bits: number | null; curve: string | null };

export function keySummary(cert: Partial<tls.PeerCertificate>): KeySummary | null {
  const bits = typeof cert.bits === "number" ? cert.bits : null;
  const curve = typeof cert.asn1Curve === "string" ? cert.asn1Curve : typeof cert.nistCurve === "string" ? cert.nistCurve : null;
  if (bits === null && !curve) return null;
  return { type: curve ? "EC" : typeof cert.modulus === "string" || typeof cert.exponent === "string" ? "RSA" : "unknown", bits, curve };
}

/** Subject common names from the leaf up to the last certificate the server sent. */
export function chainSummary(cert: tls.DetailedPeerCertificate | Partial<tls.PeerCertificate>) {
  const names: string[] = [];
  let current = cert as Partial<tls.DetailedPeerCertificate> | undefined;
  const seen = new Set<unknown>();
  while (current && !seen.has(current) && names.length < 8) {
    seen.add(current);
    const subject = current.subject as Record<string, unknown> | undefined;
    names.push(String(subject?.CN ?? subject?.O ?? "unnamed"));
    const next = current.issuerCertificate as Partial<tls.DetailedPeerCertificate> | undefined;
    if (!next || next === current || next.fingerprint256 === current.fingerprint256) break;
    current = next;
  }
  return names;
}

export type LegacyProtocolResult = { status: "accepted" | "not-accepted" | "unknown"; protocol: string | null };

/**
 * Offers only TLS 1.0/1.1 to the primary address. Only a completed handshake
 * is evidence ("accepted"); refusals, alerts, resets and local OpenSSL limits
 * all mean "not-accepted", and timeouts mean "unknown", so the probe can never
 * produce a finding the server did not demonstrate.
 */
export function probeLegacyProtocols(host: string, address: string, deadline: number, connect: TlsConnector, signal?: AbortSignal): Promise<LegacyProtocolResult> {
  const budget = Math.min(TLS_TIMEOUT_MS, remainingMs(deadline));
  if (!budget || signal?.aborted) return Promise.resolve({ status: "unknown", protocol: null });
  return new Promise((resolve) => {
    let socket: TlsSocket | undefined;
    let settled = false;
    const done = (result: LegacyProtocolResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      disposeAbort();
      socket?.destroy();
      resolve(result);
    };
    const timer = setTimeout(() => done({ status: "unknown", protocol: null }), budget);
    const disposeAbort = onAbort(signal, () => done({ status: "unknown", protocol: null }));
    try {
      socket = connect({ host: address, port: 443, servername: host, rejectUnauthorized: false, minVersion: "TLSv1", maxVersion: "TLSv1.1", ciphers: "DEFAULT:@SECLEVEL=0", timeout: budget });
    } catch {
      done({ status: "not-accepted", protocol: null });
      return;
    }
    socket.once("secureConnect", () => done({ status: "accepted", protocol: socket?.getProtocol?.() ?? null }));
    socket.once("error", () => done({ status: "not-accepted", protocol: null }));
    socket.once("timeout", () => done({ status: "unknown", protocol: null }));
  });
}

function collectTlsCandidate(host: string, address: string, deadline: number, connect: TlsConnector, now: number, signal?: AbortSignal): Promise<TlsEvidence> {
  const budget = Math.min(TLS_TIMEOUT_MS, remainingMs(deadline));
  if (!budget) return Promise.reject(timeoutError("TLS handshake timed out."));

  return new Promise((resolve, reject) => {
    let socket: TlsSocket | undefined;
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let disposeAbort = () => undefined as void;
    const done = (callback: () => void) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      disposeAbort();
      socket?.destroy();
      callback();
    };

    const fail = (error: unknown) => done(() => reject(error));
    disposeAbort = onAbort(signal, () => fail(new InspectionAbortedError()));
    if (settled) return;
    try {
      socket = connect({
        host: address,
        port: 443,
        servername: host,
        rejectUnauthorized: false,
        ALPNProtocols: ["h2", "http/1.1"],
        timeout: budget,
      });
      timer = setTimeout(() => fail(timeoutError("TLS handshake timed out.")), budget);
    } catch (error) {
      fail(error);
      return;
    }

    socket.once("secureConnect", () => {
      try {
        const cert = socket!.getPeerCertificate(true);
        if (!cert || !Object.keys(cert).length) {
          fail(new Error("TLS peer certificate was unavailable."));
          return;
        }
        const hostnameError = tls.checkServerIdentity(host, cert);
        const validTo = cert.valid_to ?? null;
        const validFrom = cert.valid_from ?? null;
        const result = {
          address,
          protocol: socket!.getProtocol(),
          cipher: cipherSummary(socket!),
          alpn: typeof socket!.alpnProtocol === "string" ? socket!.alpnProtocol : null,
          key: keySummary(cert),
          chain: chainSummary(cert),
          authorized: socket!.authorized,
          authorizationError: socket!.authorizationError ? String(socket!.authorizationError) : null,
          hostnameValid: !hostnameError,
          hostnameError: hostnameError?.message ?? null,
          subject: cert.subject ?? null,
          issuer: cert.issuer ?? null,
          subjectaltname: cert.subjectaltname ?? null,
          validFrom,
          validTo,
          validityDatesValid: certificateValidityDatesValid(validFrom, validTo),
          daysRemaining: certificateDaysRemaining(validTo, now),
          notYetValid: certificateNotYetValid(validFrom, now),
          fingerprint256: cert.fingerprint256 ?? null,
        };
        done(() => resolve(result));
      } catch (error) {
        fail(new Error(error instanceof Error ? "TLS certificate could not be parsed." : "TLS probe failed."));
      }
    });
    socket.once("timeout", () => fail(timeoutError("TLS handshake timed out.")));
    socket.once("error", (error) => fail(error));
  });
}

/**
 * A reset during the handshake is often a passing hiccup at a busy edge or
 * middlebox. One more try on the same address, while the budget allows,
 * keeps it from deciding the whole collector.
 */
async function collectWithRetry(host: string, address: string, deadline: number, connect: TlsConnector, now: number, signal?: AbortSignal) {
  try {
    return await collectTlsCandidate(host, address, deadline, connect, now, signal);
  } catch (error) {
    if (error instanceof InspectionAbortedError || errorCode(error) !== "ECONNRESET" || remainingMs(deadline) < 1_000) throw error;
    return collectTlsCandidate(host, address, deadline, connect, now, signal);
  }
}

/**
 * An IPv6 address the inspector has no route to says nothing about the host:
 * an IPv4-only inspector would otherwise mark every dual-stack site partial.
 * The endpoint stays in the evidence with its error code.
 */
function inspectorHasNoRoute(endpoint: { address: string; code?: string | null }) {
  return isIPv6(endpoint.address) && LOCAL_PATH_CODES.has(endpoint.code ?? "");
}

export type TlsEndpoint = {
  address: string;
  fingerprint256: string | null;
  valid: boolean;
  problem: string | null;
} | { address: string; error: string; code: string | null };

function endpointSummary(result: TlsEvidence): TlsEndpoint {
  const daysRemaining = typeof result.daysRemaining === "number" ? result.daysRemaining : null;
  const problem = result.authorized !== true ? "untrusted chain" + (result.authorizationError ? " (" + String(result.authorizationError) + ")" : "")
    : result.hostnameValid !== true ? "hostname mismatch"
      : daysRemaining !== null && daysRemaining < 0 ? "expired"
        : result.notYetValid === true ? "not yet valid"
          : null;
  return { address: String(result.address), fingerprint256: typeof result.fingerprint256 === "string" ? result.fingerprint256 : null, valid: problem === null, problem };
}

/**
 * After the first successful handshake, the remaining eligible addresses are
 * checked in parallel within the same TLS budget. A load balancer node that
 * serves a stale or wrong certificate is invisible when only one address is
 * inspected. Connection failures here are recorded but never scored.
 */
async function compareRemainingEndpoints(host: string, primary: TlsEvidence, rest: string[], deadline: number, connect: TlsConnector, now: number, signal?: AbortSignal) {
  const settled = await Promise.allSettled(rest.map((address) => collectWithRetry(host, address, deadline, connect, now, signal)));
  throwIfAborted(signal);
  const endpoints: TlsEndpoint[] = [endpointSummary(primary), ...settled.map((outcome, index): TlsEndpoint => outcome.status === "fulfilled"
    ? endpointSummary(outcome.value)
    : { address: rest[index], error: errorMessage(outcome.reason), code: errorCode(outcome.reason) })];
  const observed = endpoints.filter((endpoint): endpoint is Extract<TlsEndpoint, { valid: boolean }> => "valid" in endpoint);
  const fingerprints = new Set(observed.map((endpoint) => endpoint.fingerprint256));
  return {
    endpoints,
    endpointsCompared: observed.length,
    certificatesIdentical: observed.length > 1 ? fingerprints.size === 1 : null,
    invalidEndpoints: observed.filter((endpoint) => !endpoint.valid).map((endpoint) => endpoint.address + ": " + endpoint.problem),
  };
}

export async function collectTls(host: string, rawAddresses: string[] | string, options: TlsCollectionOptions = {}): Promise<TlsEvidence> {
  const addresses = validateResolvedAddresses(Array.isArray(rawAddresses) ? rawAddresses : [rawAddresses]);
  const deadline = options.deadline ?? createDeadline(TLS_TOTAL_TIMEOUT_MS);
  const connect = options.connect ?? ((connectionOptions) => tls.connect(connectionOptions));
  const now = options.now ?? Date.now();
  const attempts: TlsAttempt[] = [];
  const eligible = addresses.slice(0, TLS_MAX_ADDRESS_ATTEMPTS);

  for (const [index, address] of eligible.entries()) {
    throwIfAborted(options.signal);
    if (!remainingMs(deadline)) break;
    try {
      const primary = await collectWithRetry(host, address, deadline, connect, now, options.signal);
      const [comparison, legacyProtocols] = await Promise.all([
        compareRemainingEndpoints(host, primary, eligible.slice(index + 1), deadline, connect, now, options.signal),
        options.legacyProbe === false ? Promise.resolve(null) : probeLegacyProtocols(host, address, deadline, connect, options.signal),
      ]);
      throwIfAborted(options.signal);
      const endpoints = [...attempts, ...comparison.endpoints];
      const errors: TlsError[] = endpoints.flatMap((endpoint) => "error" in endpoint && !inspectorHasNoRoute(endpoint)
        ? [{ probe: "TLS", message: `${endpoint.address}: ${endpoint.error}` }]
        : []);
      if (eligible.length < addresses.length) {
        errors.push({ probe: "TLS", message: `Checked the first ${eligible.length} of ${addresses.length} resolved addresses within the probe limit.` });
      }
      if (legacyProtocols?.status === "unknown") {
        errors.push({ probe: "TLS", message: `Legacy protocol support could not be determined for ${address}.` });
      }
      return {
        ...primary, attempts, ...comparison, endpoints, legacyProtocols,
        _meta: { status: errors.length ? "partial" : "ok", errors },
      };
    } catch (error) {
      if (error instanceof InspectionAbortedError) throw error;
      attempts.push({ address, error: errorMessage(error), code: errorCode(error) });
    }
  }

  // A modern handshake that was turned down at TLS level may mean the server
  // only speaks TLS 1.0/1.1. That is an observation, not missing evidence.
  const rejected = attempts.find((attempt) => HANDSHAKE_REJECTION.test(attempt.code ?? ""));
  if (rejected && options.legacyProbe !== false) {
    const legacyProtocols = await probeLegacyProtocols(host, rejected.address, deadline, connect, options.signal);
    throwIfAborted(options.signal);
    if (legacyProtocols.status === "accepted") {
      return {
        address: rejected.address, protocol: legacyProtocols.protocol, attempts, refused: false, legacyOnly: true, legacyProtocols,
        _meta: { status: "partial", errors: [{ probe: "TLS", message: `${rejected.address}: only a TLS 1.0/1.1 handshake completed, so the certificate was not evaluated.` }] },
      };
    }
  }

  const refused = connectionRefusedOnAllAddresses(attempts, addresses.length);
  const message = refused
    ? "Every address reachable from this inspector refused connections on port 443."
    : remainingMs(deadline) ? "TLS probe failed for all attempted addresses." : "TLS probe deadline exhausted.";
  return failure(message, attempts, refused);
}
