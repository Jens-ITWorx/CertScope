import { collectDns, type ResolverFactory } from "./dns";
import type { DsQuery } from "./dnssec";
import { evaluateDiagnostics } from "./diagnostics";
import { collectTls, type TlsConnector } from "./tls";
import { collectHttp, type CandidateRequester } from "./http";
import { normalizeHost, resolvePublicHostDetailed, validateResolvedAddresses, type PublicResolution } from "./policy";
import { score } from "./score";
import type { Category, CollectorStatus, InspectionResult } from "./types";

function collectorStatus(value: { _meta?: unknown }): CollectorStatus {
  const meta = value._meta;
  if (!meta || typeof meta !== "object" || typeof (meta as Record<string, unknown>).status !== "string") return "failed";
  const status = String((meta as Record<string, unknown>).status);
  return status === "ok" || status === "partial" || status === "failed" ? status : "failed";
}

export function buildCompleteness(dns: { _meta?: unknown }, tls: { _meta?: unknown }, http: { _meta?: unknown }) {
  const collectors: Record<Category, CollectorStatus> = {
    dns: collectorStatus(dns),
    tls: collectorStatus(tls),
    http: collectorStatus(http),
  };
  const statuses = Object.values(collectors);
  const complete = statuses.filter((status) => status === "ok").length;
  const issues = [dns, tls, http].flatMap((collector) => {
    const errors = collector._meta && typeof collector._meta === "object" ? (collector._meta as Record<string, unknown>).errors : [];
    return Array.isArray(errors) ? errors.map((error) => typeof error === "object" && error !== null && "message" in error ? String((error as { message?: unknown }).message) : String(error)) : [];
  });
  return {
    status: complete === statuses.length ? "complete" as const : statuses.every((status) => status === "failed") ? "failed" as const : "partial" as const,
    complete,
    total: statuses.length,
    collectors,
    issues: [...new Set(issues)],
  };
}

export interface InspectOptions {
  /** Aborts every collector (sockets, resolvers) when the client disconnects. */
  signal?: AbortSignal;
  /**
   * Offline test seams. Production never sets these; they let the full
   * pipeline (policy, collectors, rules, score) run against scripted DNS,
   * TLS and HTTP so golden and SSRF tests need no network.
   */
  testing?: {
    resolverFactory?: ResolverFactory;
    dsQuery?: DsQuery;
    resolveHost?: typeof resolvePublicHostDetailed;
    tlsConnect?: TlsConnector;
    httpRequest?: CandidateRequester;
    now?: number;
  };
}

export async function inspectHost(rawHost: string, options: InspectOptions = {}): Promise<InspectionResult> {
  const host = normalizeHost(rawHost);
  const { signal, testing } = options;
  const started = Date.now();
  const dns = await collectDns(host, { signal, resolverFactory: testing?.resolverFactory, dsQuery: testing?.dsQuery });
  const dnsMs = Date.now() - started;
  const addresses = validateResolvedAddresses([
    ...(Array.isArray(dns.a) ? dns.a.filter((value): value is string => typeof value === "string") : []),
    ...(Array.isArray(dns.aaaa) ? dns.aaaa.filter((value): value is string => typeof value === "string") : []),
  ]);
  const familyErrors = [dns.families.ipv4.error, dns.families.ipv6.error].filter((error): error is { probe: string; message: string } => Boolean(error));
  const resolution: PublicResolution = {
    addresses,
    families: dns.families,
    _meta: { status: familyErrors.length ? "partial" : "ok", partial: familyErrors.length > 0, errors: familyErrors },
  };
  const timed = async <T,>(work: Promise<T>) => {
    const begin = Date.now();
    const value = await work;
    return { value, ms: Date.now() - begin };
  };
  const [tlsTimed, httpTimed] = await Promise.all([timed(collectTls(host, addresses, { signal, connect: testing?.tlsConnect, now: testing?.now })),
    timed(collectHttp(host, { signal, resolution, resolve: testing?.resolveHost, request: testing?.httpRequest })),]);
  const tls = tlsTimed.value;
  const http = httpTimed.value;
  const findings = evaluateDiagnostics(dns, tls, http);
  const timings = { dnsMs, tlsMs: tlsTimed.ms, httpMs: httpTimed.ms, totalMs: Date.now() - started };
  const completeness = buildCompleteness(dns, tls, http);
  return { host, inspectedAt: new Date().toISOString(), addresses, completeness, dns, tls, http, findings, score: score(findings, completeness.collectors), timings };
}
