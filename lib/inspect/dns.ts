import { Resolver } from "node:dns/promises";
import { createDeadline, InspectionAbortedError, remainingMs, withDeadline } from "./deadline";
import { queryDs, type DnssecEvidence, type DsQuery } from "./dnssec";

export const DNS_TIMEOUT_MS = 4_000;
/**
 * c-ares defaults wait about 5 s per attempt, so inside the 4 s budget a single
 * lost UDP packet would never be retried. Short attempts with retries keep a
 * lossy path inside the budget.
 */
export const DNS_RESOLVER_OPTIONS = { timeout: 1_000, tries: 3 } as const;
export const createResolver = () => new Resolver(DNS_RESOLVER_OPTIONS);

export type ProbeError = { probe: string; message: string };
export type DnsFamilyResult = { addresses: string[]; status: "ok" | "absent" | "failed"; error: ProbeError | null };
export type ResolverLike = Pick<Resolver, "resolve4" | "resolve6" | "resolveMx" | "resolveNs" | "resolveTxt" | "resolveCaa" | "cancel"> & Partial<Pick<Resolver, "resolveCname">>;
export type ResolverFactory = () => ResolverLike;
type Captured<T> = { value: T | null; error: ProbeError | null };

export type DmarcPosture = {
  status: "missing" | "invalid" | "monitor" | "quarantine" | "reject";
  /** The policy requested for this host: p, or sp when the record is inherited. */
  policy: DmarcPolicy | null;
  /** The policy requested for subdomains of the record's domain (sp, else p). */
  subdomainPolicy: DmarcPolicy | null;
  pct: number | null;
  record: string | null;
  /** The domain whose _dmarc record applies. */
  domain: string | null;
  /** True when the host has no record of its own and its organizational domain's applies. */
  inherited: boolean;
  reason: string;
};
export type DmarcPolicy = "none" | "quarantine" | "reject";

export type SpfPosture = {
  status: "missing" | "invalid" | "present" | "hardfail" | "softfail" | "neutral" | "permissive" | "incomplete";
  allQualifier: "-" | "~" | "?" | "+" | null;
  record: string | null;
  reason: string;
};

export function isAbsentDnsError(error: unknown): boolean {
  const code = typeof error === "object" && error && "code" in error
    ? String((error as { code?: unknown }).code)
    : "";
  return code === "ENODATA" || code === "ENOTFOUND" || code === "EAI_NONAME";
}

function errorCode(error: unknown) {
  return typeof error === "object" && error !== null && "code" in error
    ? String((error as { code?: unknown }).code ?? "")
    : "";
}

function failureMessage(probe: string, error: unknown) {
  return errorCode(error) === "ETIMEOUT"
    ? probe + " DNS query timed out."
    : probe + " DNS probe failed.";
}

async function resolveWithBudget<T>(
  probe: string,
  operation: (resolver: ResolverLike) => Promise<T>,
  deadline: number,
  resolverFactory: ResolverFactory,
  signal?: AbortSignal,
  ownsResolver = true,
): Promise<Captured<T>> {
  const resolver = resolverFactory();
  try {
    if (!remainingMs(deadline)) return { value: null, error: { probe, message: probe + " DNS query timed out." } };
    const value = await withDeadline(
      operation(resolver),
      deadline,
      () => resolver.cancel(),
      "DNS resolution timed out.",
      signal,
    );
    return { value, error: null };
  } catch (error) {
    if (error instanceof InspectionAbortedError) throw error;
    if (isAbsentDnsError(error)) return { value: null, error: null };
    return { value: null, error: { probe, message: failureMessage(probe, error) } };
  } finally {
    // A shared resolver is cancelled by its owner once every query is done;
    // cancelling here would abort the other in-flight queries.
    if (ownsResolver) resolver.cancel();
  }
}

export async function resolveDnsFamily(host: string, family: 4 | 6, deadline = createDeadline(DNS_TIMEOUT_MS), resolverFactory: ResolverFactory = createResolver, signal?: AbortSignal): Promise<DnsFamilyResult> {
  const probe = family === 4 ? "A" : "AAAA";
  const captured = await resolveWithBudget(probe, (resolver) => family === 4 ? resolver.resolve4(host) : resolver.resolve6(host), deadline, resolverFactory, signal);
  return familyResult(captured);
}

const flattenTxt = (records: string[][]) => records.map((parts) => parts.join(""));
export const isSpfRecord = (value: unknown): value is string => typeof value === "string" && /^\s*v=spf1(?:\s|$)/i.test(value);

/** Modifiers (exp=, redirect=) are name=value terms that may stand anywhere, also after `all`. */
const SPF_MODIFIER = /^[a-z][a-z0-9_.-]*=/i;
const SPF_ALL = /^[+\-~?]?all$/i;
const spfTerms = (record: string) => record.trim().split(/\s+/).slice(1).filter(Boolean);

/** The redirect= target, or null when an `all` mechanism makes receivers ignore it (RFC 7208 section 6.1). */
function spfRedirect(record: string) {
  const terms = spfTerms(record);
  if (terms.some((term) => SPF_ALL.test(term))) return null;
  return terms.find((term) => /^redirect=./i.test(term))?.slice("redirect=".length).toLowerCase() ?? null;
}

export type SpfDelegation = { domain: string; records: string[] };

/** Follows redirect= to the record that carries the final policy, within the lookup limit. */
export async function followSpfRedirect(record: string, resolveSpf: SpfResolver): Promise<SpfDelegation | null> {
  const visited = new Set<string>();
  let delegation: SpfDelegation | null = null;
  for (let target = spfRedirect(record); target;) {
    // A macro depends on the message, and a loop never yields a policy.
    if (target.includes("%") || visited.has(target) || visited.size >= SPF_LOOKUP_LIMIT) return null;
    visited.add(target);
    const answer = await resolveSpf(target);
    const records = answer.records.filter(isSpfRecord);
    if (answer.failed || records.length !== 1) return null;
    delegation = { domain: target, records };
    target = spfRedirect(records[0]);
  }
  return delegation;
}

/**
 * Reads the policy for senders the record does not list: the first `all`
 * mechanism, or the one behind redirect= when the caller resolved it.
 * Includes and macros are not evaluated.
 */
export function summarizeSpf(records: string[], delegation: SpfDelegation | null = null): SpfPosture {
  if (!records.length) return { status: "missing", allQualifier: null, record: null, reason: "No SPF record was observed." };
  if (records.length !== 1) return { status: "invalid", allQualifier: null, record: records[0] ?? null, reason: "Multiple SPF records were observed." };
  const record = records[0];
  const mechanisms = spfTerms(record).filter((term) => !SPF_MODIFIER.test(term));
  const index = mechanisms.findIndex((mechanism) => SPF_ALL.test(mechanism));
  if (index < 0) {
    const redirect = spfRedirect(record);
    if (!redirect) return { status: "incomplete", allQualifier: null, record, reason: "The record has no all mechanism, so unlisted senders get a neutral result." };
    const delegated = delegation ? summarizeSpf(delegation.records) : null;
    return delegated?.allQualifier
      ? { ...delegated, record, reason: delegated.reason + " It is published at " + delegation!.domain + " (redirect=)." }
      : { status: "incomplete", allQualifier: null, record, reason: "The policy continues at " + redirect + " (redirect=) and could not be evaluated." };
  }
  // Receivers stop at the first all. After +all nothing else matters; after a
  // stricter one, the senders listed behind it are silently rejected.
  if (index !== mechanisms.length - 1 && !/^\+?all$/i.test(mechanisms[index])) {
    return { status: "invalid", allQualifier: null, record, reason: "The SPF all mechanism is not terminal, so the mechanisms after it are ignored." };
  }
  type SpfQualifier = NonNullable<SpfPosture["allQualifier"]>;
  const qualifier: SpfQualifier = (mechanisms[index][0] === "-" || mechanisms[index][0] === "~" || mechanisms[index][0] === "?" || mechanisms[index][0] === "+")
    ? mechanisms[index][0] as SpfQualifier
    : "+";
  const posture: Record<SpfQualifier, Pick<SpfPosture, "status" | "reason">> = {
    "-": { status: "hardfail", reason: "The terminal -all mechanism rejects unauthorized senders." },
    "~": { status: "softfail", reason: "The terminal ~all mechanism soft-fails unauthorized senders." },
    "?": { status: "neutral", reason: "The terminal ?all mechanism is neutral for unauthorized senders." },
    "+": { status: "permissive", reason: "The terminal +all mechanism authorizes every sender." },
  };
  return { ...posture[qualifier], allQualifier: qualifier, record };
}

const dmarcPolicy = (value: string | undefined): DmarcPolicy | null =>
  value === "none" || value === "quarantine" || value === "reject" ? value : null;

export type ParsedDmarc = {
  valid: boolean;
  policy: DmarcPolicy | null;
  subdomainPolicy: DmarcPolicy | null;
  pct: number | null;
  /** t=y (RFC 9989): receivers apply one level less than the requested policy. */
  testing: boolean;
  /** Without a p tag but with a report address, receivers use p=none. */
  assumed: boolean;
  tags: Record<string, string>;
};

export function parseDmarcRecord(record: string): ParsedDmarc {
  const tags = new Map<string, string>();
  let invalid = false;
  for (const part of record.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [rawName, ...rawValue] = trimmed.split("=");
    const name = rawName.trim().toLowerCase();
    const value = rawValue.join("=").trim().toLowerCase();
    if (!/^[a-z][a-z0-9-]*$/.test(name) || !value || tags.has(name)) invalid = true;
    else tags.set(name, value);
  }
  if (tags.get("v") !== "dmarc1") invalid = true;
  const assumed = !tags.has("p") && /^mailto:./.test(tags.get("rua") ?? "");
  const policy = assumed ? "none" : dmarcPolicy(tags.get("p"));
  if (!policy) invalid = true;
  const pctRaw = tags.get("pct");
  const pct = pctRaw === undefined ? 100 : /^\d+$/.test(pctRaw) ? Number(pctRaw) : null;
  if (pct === null || !Number.isInteger(pct) || pct < 0 || pct > 100) invalid = true;
  return { valid: !invalid, policy, subdomainPolicy: dmarcPolicy(tags.get("sp")) ?? policy, pct, testing: tags.get("t") === "y", assumed, tags: Object.fromEntries(tags) };
}

/**
 * Keeps the TXT answers that are DMARC records. Receivers discard anything
 * else at _dmarc, such as a wildcard SPF or verification record. An attempt
 * with a wrong version tag is only kept when nothing better exists, so it can
 * be reported as malformed instead of missing.
 */
export function selectDmarcRecords(txt: string[]) {
  const records = txt.filter((value) => /^\s*v\s*=\s*DMARC1\s*(?:;|$)/i.test(value));
  return records.length ? records : txt.filter((value) => /^\s*(?:v\s*=\s*)?DMARC/i.test(value));
}

/** Parents asked for an organizational policy, closest first (RFC 9989 section 4.10 limits the walk). */
export function dmarcParents(host: string) {
  const labels = host.split(".");
  return labels.map((_, index) => labels.slice(index).join(".")).slice(Math.max(1, labels.length - 7));
}

/**
 * Chooses the record of the organizational domain from the parents' answers:
 * psd=n marks it, psd=y marks its parent, and otherwise it is the shortest
 * name that publishes a record. Ambiguous (multiple) records do not count.
 */
export function organizationalDmarc(answers: Array<{ domain: string; records: string[] }>) {
  let chosen: { domain: string; record: string } | null = null;
  for (const { domain, records } of answers) {
    if (records.length !== 1) continue;
    const { tags } = parseDmarcRecord(records[0]);
    if (tags.v !== "dmarc1") continue;
    // A public suffix's record only applies when nothing below it has one.
    if (tags.psd === "y") return chosen ?? { domain, record: records[0] };
    chosen = { domain, record: records[0] };
    if (tags.psd === "n") return chosen;
  }
  return chosen;
}

export function summarizeDmarc(records: string[], source: { domain: string | null; inherited: boolean } = { domain: null, inherited: false }): DmarcPosture {
  const base = { policy: null, subdomainPolicy: null, pct: null, record: records[0] ?? null, ...source };
  if (!records.length) return { ...base, status: "missing", reason: "No DMARC record was observed." };
  if (records.length !== 1) return { ...base, status: "invalid", reason: "Multiple DMARC records were observed." };
  const parsed = parseDmarcRecord(records[0]);
  const { pct, subdomainPolicy } = parsed;
  const policy = source.inherited ? subdomainPolicy : parsed.policy;
  if (!parsed.valid || !policy) return { ...base, policy, subdomainPolicy, pct, status: "invalid", reason: "The DMARC record is malformed or uses an unsupported policy." };
  const tag = source.inherited && parsed.tags.sp ? "sp" : "p";
  const applied = !parsed.testing ? policy : policy === "reject" ? "quarantine" : "none";
  const reason = parsed.assumed ? "The record has no p= tag, so receivers only monitor failures."
    : policy === "none" ? tag + "=none monitors failures without enforcement."
      : pct === 0 ? "pct=0 applies the policy to no messages."
        : parsed.testing ? "t=y marks the policy as a test, so receivers apply " + (applied === "none" ? "no enforcement." : "quarantine instead of reject.")
          : "An enforcing DMARC policy was observed.";
  return { ...base, policy, subdomainPolicy, pct, status: applied === "none" || pct === 0 ? "monitor" : applied, reason };
}

export type CaaRecord = { critical: number; tag: string; value: string };
export type CaaPolicy = {
  status: "present" | "absent" | "unknown";
  /** The closest domain (the host or a parent) that publishes CAA records. */
  domain: string | null;
  issue: string[];
  issuewild: string[];
  iodef: string[];
  records: CaaRecord[];
};

/** CAA is inherited: a CA checks the host, then each parent until a record set is found (RFC 8659). */
export function caaCandidates(host: string) {
  const labels = host.split(".");
  return labels.slice(0, Math.max(1, labels.length - 1)).map((_, index) => labels.slice(index).join("."));
}

function normalizeCaa(records: Array<Record<string, unknown>>): CaaRecord[] {
  return records.map((record) => {
    // Newer Node.js versions add the record type ("CAA") next to the property itself.
    const tag = Object.keys(record).find((key) => key !== "critical" && key !== "type") ?? "unknown";
    return { critical: Number(record.critical ?? 0), tag: tag.toLowerCase(), value: String(record[tag] ?? "") };
  });
}

export function summarizeCaa(candidates: string[], answers: Array<Captured<Array<Record<string, unknown>>>>): CaaPolicy {
  const empty = { issue: [], issuewild: [], iodef: [], records: [] };
  for (const [index, answer] of answers.entries()) {
    // A failed lookup closer to the host hides whether a nearer policy exists.
    if (answer.error) return { status: "unknown", domain: null, ...empty };
    const records = normalizeCaa(answer.value ?? []);
    if (records.length) {
      const values = (tag: string) => records.filter((record) => record.tag === tag).map((record) => record.value);
      return { status: "present", domain: candidates[index], issue: values("issue"), issuewild: values("issuewild"), iodef: values("iodef"), records };
    }
  }
  return { status: "absent", domain: null, ...empty };
}

export const SPF_LOOKUP_LIMIT = 10;
export type SpfLookups = {
  /** DNS-querying terms counted per RFC 7208 section 4.6.4 (include, a, mx, ptr, exists, redirect). */
  count: number;
  exceeded: boolean;
  /** False when an include could not be resolved, so the count is a lower bound. */
  complete: boolean;
  includes: string[];
};

const SPF_LOOKUP_TERM = /^[+\-~?]?(include:|exists:|redirect=|a(?=$|[:/])|mx(?=$|[:/])|ptr(?=$|:))/i;

/**
 * Counts SPF lookups by resolving include/redirect targets level by level,
 * stopping as soon as the limit is passed. Macro targets cannot be resolved
 * deterministically and mark the count as incomplete.
 */
export type SpfResolver = (domain: string) => Promise<{ records: string[]; failed: boolean }>;

export async function countSpfLookups(record: string, resolveSpf: SpfResolver): Promise<SpfLookups> {
  const state: SpfLookups = { count: 0, exceeded: false, complete: true, includes: [] };
  const visited = new Set<string>();
  let level = [record];
  while (level.length && !state.exceeded) {
    const targets: string[] = [];
    for (const current of level) {
      for (const term of current.trim().split(/\s+/).slice(1)) {
        const match = SPF_LOOKUP_TERM.exec(term);
        if (!match) continue;
        state.count += 1;
        const mechanism = match[1].toLowerCase();
        if (mechanism === "include:" || mechanism === "redirect=") {
          const target = term.slice(term.toLowerCase().indexOf(mechanism) + mechanism.length).toLowerCase();
          if (target.includes("%")) state.complete = false;
          else if (!visited.has(target)) {
            visited.add(target);
            targets.push(target);
          }
        }
      }
    }
    if (state.count > SPF_LOOKUP_LIMIT) {
      state.exceeded = true;
      break;
    }
    const resolved = await Promise.all(targets.map(async (target) => ({ target, ...(await resolveSpf(target)) })));
    level = [];
    for (const item of resolved) {
      state.includes.push(item.target);
      const spf = item.records.filter(isSpfRecord);
      if (item.failed || spf.length !== 1) state.complete = false;
      if (spf.length === 1) level.push(spf[0]);
    }
  }
  return state;
}

export interface DnsCollectionOptions {
  deadline?: number;
  resolverFactory?: ResolverFactory;
  signal?: AbortSignal;
  /** DS lookup over the DNS wire protocol (test seam). */
  dsQuery?: DsQuery;
}

function familyResult(captured: Captured<string[] | null>): DnsFamilyResult {
  const addresses = captured.value ?? [];
  return { addresses, status: captured.error ? "failed" : addresses.length ? "ok" : "absent", error: captured.error };
}

export async function collectDns(host: string, options: DnsCollectionOptions = {}) {
  const deadline = options.deadline ?? createDeadline(DNS_TIMEOUT_MS);
  // One resolver (one c-ares channel) serves every query of this collection.
  // All queries share one deadline, so a timeout cancelling the channel is
  // exactly what each query would do on its own.
  const shared = (options.resolverFactory ?? createResolver)();
  const capture = <T,>(probe: string, fn: (resolver: ResolverLike) => Promise<T>) => resolveWithBudget(probe, fn, deadline, () => shared, options.signal, false);
  try {
    const candidates = caaCandidates(host);
    // An injected resolver means an offline test: never send a real wire query then.
    const dsQuery: DsQuery = options.dsQuery ?? (options.resolverFactory
      ? async () => ({ status: "unknown", dsRecords: 0, validated: null, reason: "DS lookup not performed with an injected resolver." })
      : queryDs);
    const dnssecPending: Promise<DnssecEvidence> = dsQuery(host, deadline, options.signal)
      .catch((error: unknown) => {
        if (error instanceof InspectionAbortedError) throw error;
        return { status: "unknown" as const, dsRecords: 0, validated: null, reason: "The DS query failed." };
      });
    const parents = dmarcParents(host);
    // One Promise.all for everything: an abort then rejects once, with no
    // pending query left to reject unobserved.
    const [[a, aaaa, cname, mx, ns, txtRaw, dmarcRaw, mtaStsRaw, tlsRptRaw, ...caaRaw], parentDmarc, dnssec] = await Promise.all([Promise.all([
      capture("A", (resolver) => resolver.resolve4(host)),
      capture("AAAA", (resolver) => resolver.resolve6(host)),
      capture("CNAME", (resolver) => resolver.resolveCname?.(host) ?? Promise.resolve([])),
      capture("MX", (resolver) => resolver.resolveMx(host)),
      capture("NS", (resolver) => resolver.resolveNs(host)),
      capture("TXT", (resolver) => resolver.resolveTxt(host)),
      capture("DMARC", (resolver) => resolver.resolveTxt("_dmarc." + host)),
      capture("MTA-STS", (resolver) => resolver.resolveTxt("_mta-sts." + host)),
      capture("TLS-RPT", (resolver) => resolver.resolveTxt("_smtp._tls." + host)),
      ...candidates.map((domain) => capture("CAA", (resolver) => resolver.resolveCaa(domain) as Promise<unknown> as Promise<Array<Record<string, unknown>>>)),
    ]), Promise.all(parents.map((domain) => capture("DMARC", (resolver) => resolver.resolveTxt("_dmarc." + domain)))), dnssecPending]);

    const txt = flattenTxt(txtRaw.value ?? []);
    const dmarc = selectDmarcRecords(flattenTxt(dmarcRaw.value ?? []));
    // Parents only matter for a host without its own record. Top-level domains
    // rarely publish one, so a failed answer there hides nothing.
    const parentError = dmarc.length ? null : parentDmarc.find((answer, index) => answer.error && parents[index].includes("."))?.error ?? null;
    const organizational = dmarc.length || dmarcRaw.error || parentError ? null
      : organizationalDmarc(parentDmarc.map((answer, index) => ({ domain: parents[index], records: selectDmarcRecords(flattenTxt(answer.value ?? [])) })));
    const dmarcPosture = organizational
      ? summarizeDmarc([organizational.record], { domain: organizational.domain, inherited: true })
      : summarizeDmarc(dmarc, { domain: dmarc.length ? host : null, inherited: false });

    const spfRecords = txt.filter(isSpfRecord);
    const spfAnswers = new Map<string, ReturnType<SpfResolver>>();
    const resolveSpf: SpfResolver = (domain) => {
      const known = spfAnswers.get(domain) ?? capture("SPF include", (resolver) => resolver.resolveTxt(domain))
        .then((answer) => ({ records: flattenTxt(answer.value ?? []), failed: Boolean(answer.error) }));
      spfAnswers.set(domain, known);
      return known;
    };
    const [spfLookups, spfDelegation] = spfRecords.length === 1
      ? await Promise.all([countSpfLookups(spfRecords[0], resolveSpf), followSpfRedirect(spfRecords[0], resolveSpf)])
      : [null, null];
    const caa = summarizeCaa(candidates, caaRaw as Array<Captured<Array<Record<string, unknown>>>>);
    const mtaSts = flattenTxt(mtaStsRaw.value ?? []).filter((record) => /^v=STSv1\b/i.test(record.trim()));
    const tlsRpt = flattenTxt(tlsRptRaw.value ?? []).filter((record) => /^v=TLSRPTv1\b/i.test(record.trim()));
    // Probe failures are reported once per probe name (CAA queries several domains).
    const errors = [...new Map([a.error, aaaa.error, cname.error, mx.error, ns.error, txtRaw.error, dmarcRaw.error ?? parentError, mtaStsRaw.error, tlsRptRaw.error, ...caaRaw.map((item) => item.error)]
      .filter((item): item is ProbeError => Boolean(item))
      .map((item) => [item.probe, item] as const)).values()];
    const valuesAvailable = Boolean((a.value?.length ?? 0) + (aaaa.value?.length ?? 0) + (mx.value?.length ?? 0) + (ns.value?.length ?? 0) + txt.length + dmarc.length);
    const status = errors.length ? (valuesAvailable ? "partial" : "failed") : "ok";
    const ipv4 = familyResult(a);
    const ipv6 = familyResult(aaaa);

    return {
      addresses: [...ipv4.addresses, ...ipv6.addresses],
      families: { ipv4, ipv6 },
      a: a.value ?? [],
      aaaa: aaaa.value ?? [],
      cname: cname.value ?? [],
      mx: mx.value ?? [],
      ns: ns.value ?? [],
      txt,
      spf: spfRecords,
      spfLookups,
      dmarc,
      caa,
      dnssec,
      mtaSts,
      tlsRpt,
      spfPosture: summarizeSpf(spfRecords, spfDelegation),
      dmarcPosture,
      _meta: { status, partial: status === "partial", errors },
    };
  } finally {
    shared.cancel();
  }
}
