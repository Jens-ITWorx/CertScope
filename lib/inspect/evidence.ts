import type { collectDns, ProbeError } from "./dns";
import type { analyzeHeaders, HeaderMap } from "./headers";
import type { PublicResolution } from "./policy";
import type { KeySummary, LegacyProtocolResult, TlsEndpoint } from "./tls";
import type { CookieFlags } from "./http";

/**
 * Typed evidence produced by the collectors and consumed by the rules, the
 * report and the UI. Every field is optional on purpose: rules must stay
 * correct on partial evidence (a failed probe, an imported or older report),
 * so absence is a normal state rather than an error. The types exist to catch
 * misspelled or misused fields at compile time, not to promise completeness.
 */
export type CollectorMetaEvidence = { status?: string; partial?: boolean; errors?: ProbeError[] };

/** Optional at every depth: nested records may be partial in imported or failed evidence. */
export type DeepPartial<T> = T extends Array<infer U> ? Array<DeepPartial<U>> : T extends object ? { [K in keyof T]?: DeepPartial<T[K]> } : T;

export type DnsCollection = Awaited<ReturnType<typeof collectDns>>;
export type DnsEvidence = DeepPartial<DnsCollection>;

export interface TlsAttempt { address: string; error: string; code: string | null }

export interface TlsEvidence {
  address?: string;
  protocol?: string | null;
  cipher?: { name: string; version: string } | null;
  alpn?: string | null;
  key?: KeySummary | null;
  chain?: string[];
  authorized?: boolean;
  authorizationError?: string | null;
  hostnameValid?: boolean;
  hostnameError?: string | null;
  subject?: unknown;
  issuer?: unknown;
  subjectaltname?: string | null;
  validFrom?: string | null;
  validTo?: string | null;
  validityDatesValid?: boolean;
  daysRemaining?: number | null;
  notYetValid?: boolean | null;
  fingerprint256?: string | null;
  attempts?: TlsAttempt[];
  endpoints?: TlsEndpoint[];
  endpointsCompared?: number;
  certificatesIdentical?: boolean | null;
  invalidEndpoints?: string[];
  legacyProtocols?: LegacyProtocolResult | null;
  /** True when no modern handshake succeeded but a TLS 1.0/1.1-only one did. */
  legacyOnly?: boolean;
  refused?: boolean;
  error?: string;
  _meta?: CollectorMetaEvidence;
}

export interface HttpHop {
  url?: string;
  address?: string;
  addresses?: string[];
  status?: number | null;
  location?: string | null;
  headers?: HeaderMap;
  cookies?: Array<Partial<CookieFlags>>;
  headerPosture?: ReturnType<typeof analyzeHeaders>;
  resolution?: PublicResolution["_meta"];
  attempts?: Array<{ address: string; error: string }>;
  validated?: boolean;
  error?: string;
  code?: string;
  from?: string;
}

export interface HttpEvidence {
  http?: HttpHop;
  httpRedirectsToHttps?: boolean;
  httpRedirectTarget?: HttpHop | null;
  httpsChain?: HttpHop[];
  httpsDowngrade?: boolean;
  finalUrl?: string | null;
  _meta?: CollectorMetaEvidence;
}

/**
 * Field lists checked against the types at compile time (both directions), so
 * evidence pointers in findings can be validated by a test.
 */
export const TLS_EVIDENCE_FIELDS = ["address", "protocol", "cipher", "alpn", "key", "chain", "authorized", "authorizationError", "hostnameValid", "hostnameError", "subject", "issuer", "subjectaltname", "validFrom", "validTo", "validityDatesValid", "daysRemaining", "notYetValid", "fingerprint256", "attempts", "endpoints", "endpointsCompared", "certificatesIdentical", "invalidEndpoints", "legacyProtocols", "legacyOnly", "refused", "error", "_meta"] as const satisfies ReadonlyArray<keyof TlsEvidence>;
export const HTTP_EVIDENCE_FIELDS = ["http", "httpRedirectsToHttps", "httpRedirectTarget", "httpsChain", "httpsDowngrade", "finalUrl", "_meta"] as const satisfies ReadonlyArray<keyof HttpEvidence>;
export const DNS_EVIDENCE_FIELDS = ["addresses", "families", "a", "aaaa", "cname", "mx", "ns", "txt", "spf", "spfLookups", "dmarc", "caa", "dnssec", "mtaSts", "tlsRpt", "spfPosture", "dmarcPosture", "_meta"] as const satisfies ReadonlyArray<keyof DnsCollection>;
type Exhaustive<T extends never> = T;
export type EvidenceFieldListsAreExhaustive = [
  Exhaustive<Exclude<keyof TlsEvidence, (typeof TLS_EVIDENCE_FIELDS)[number]>>,
  Exhaustive<Exclude<keyof HttpEvidence, (typeof HTTP_EVIDENCE_FIELDS)[number]>>,
  Exhaustive<Exclude<keyof DnsCollection, (typeof DNS_EVIDENCE_FIELDS)[number]>>,
];
