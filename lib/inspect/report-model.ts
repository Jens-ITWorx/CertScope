import { scoreBreakdown } from "./report-insights";
import type { Category, CollectorStatus, CompletenessStatus, Finding, InspectionResult, ScoreCap, Severity } from "./types";

/**
 * The single derived view of one report. Every number, count, tone and label
 * the interface shows is computed here, so the score rail, the score ledger,
 * the findings lenses and the inspector cannot disagree with each other.
 */

export const CATEGORIES: Category[] = ["dns", "tls", "http"];
export const SEVERITY_ORDER: Severity[] = ["critical", "warning", "info", "good"];

/** steady ≥ 90, caution 75–89, alert < 75; unknown when the evidence cannot support a score. */
export type Tone = "steady" | "caution" | "alert" | "unknown";

export function toneForScore(value: number): Exclude<Tone, "unknown"> {
  return value >= 90 ? "steady" : value >= 75 ? "caution" : "alert";
}

export type CategoryModel = {
  category: Category;
  label: string;
  score: number;
  /** False when the collector failed: the score then rests on no observations. */
  observed: boolean;
  status: CollectorStatus;
  provisional: boolean;
  tone: Tone;
  /** Findings that lowered this category, as ranked by the rules. */
  deductions: Array<Pick<Finding, "id" | "title" | "scoreImpact" | "severity">>;
  /** Points removed from 100 as shown in the ledger (never more than 100). */
  removed: number;
  /** True when the raw deductions exceed 100 and the score was clamped at 0. */
  floored: boolean;
  findingCount: number;
};

export type OverallModel = {
  /** Null when no collector produced evidence. */
  value: number | null;
  uncapped: number;
  cap: ScoreCap | null;
  provisional: boolean;
  tone: Tone;
  explanation: string;
};

export type TimingSegment = { category: Category; startMs: number; durationMs: number };
export type TimingModel = { totalMs: number; scaleMs: number; segments: TimingSegment[] };

export type FindingCounts = Record<"all" | Severity, number>;

export type ReportModel = {
  findings: Finding[];
  counts: FindingCounts;
  /** Findings with a negative score impact. */
  costing: number;
  categories: Record<Category, CategoryModel>;
  overall: OverallModel;
  coverage: { status: CompletenessStatus; complete: number; total: number; label: string };
  timings: TimingModel | null;
  addresses: string[];
  /** Ambient posture for the interface: follows the report, never decoration. */
  posture: "steady" | "caution" | "alert" | "partial" | "failed";
};

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, warning: 1, info: 2, good: 3 };

export function sortFindings(findings: Finding[]) {
  return [...findings].sort((left, right) => SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity]
    || left.scoreImpact - right.scoreImpact
    || left.id.localeCompare(right.id));
}

export function countFindings(findings: Finding[]): FindingCounts {
  const counts: FindingCounts = { all: findings.length, critical: 0, warning: 0, info: 0, good: 0 };
  for (const finding of findings) counts[finding.severity]++;
  return counts;
}

export function coverageLabel(status: CompletenessStatus) {
  return status === "complete" ? "Complete inspection" : status === "partial" ? "Partial inspection" : "Inspection failed";
}

function timingModel(result: InspectionResult): TimingModel | null {
  const timings = result.timings;
  if (!timings || ![timings.dnsMs, timings.tlsMs, timings.httpMs, timings.totalMs].every((value) => Number.isFinite(value) && value >= 0)) return null;
  const segments: TimingSegment[] = [
    { category: "dns", startMs: 0, durationMs: timings.dnsMs },
    { category: "tls", startMs: timings.dnsMs, durationMs: timings.tlsMs },
    { category: "http", startMs: timings.dnsMs, durationMs: timings.httpMs },
  ];
  const scaleMs = Math.max(timings.totalMs, ...segments.map((segment) => segment.startMs + segment.durationMs), 1);
  return { totalMs: timings.totalMs, scaleMs, segments };
}

export function buildReportModel(result: InspectionResult): ReportModel {
  const findings = sortFindings(result.findings);
  const breakdown = scoreBreakdown(result);
  const severityById = new Map(result.findings.map((finding) => [finding.id, finding.severity]));
  const categories = Object.fromEntries(breakdown.map((item) => {
    const status = result.completeness.collectors[item.category];
    const observed = status !== "failed";
    const rawTotal = item.deductions.reduce((sum, deduction) => sum + deduction.scoreImpact, 100);
    const model: CategoryModel = {
      category: item.category,
      label: item.category.toUpperCase(),
      score: item.score,
      observed,
      status,
      provisional: status === "partial",
      tone: status === "ok" ? toneForScore(item.score) : "unknown",
      deductions: item.deductions.map((deduction) => ({ ...deduction, severity: severityById.get(deduction.id) ?? "warning" })),
      removed: observed ? 100 - item.score : 0,
      floored: observed && item.score === 0 && rawTotal < 0,
      findingCount: result.findings.filter((finding) => finding.category === item.category).length,
    };
    return [item.category, model];
  })) as Record<Category, CategoryModel>;

  const failed = result.completeness.status === "failed";
  const provisional = result.completeness.status === "partial";
  const { dns, tls, http } = result.score.categories;
  const uncapped = result.score.uncapped ?? result.score.overall;
  const explanation = result.score.cap
    ? `Capped at ${result.score.cap.limit} by a critical finding; the average is ${uncapped}`
    : failed ? "Score unavailable because the collectors failed"
      : provisional ? "Based on incomplete evidence"
        : `(DNS ${dns} + TLS ${tls} + HTTP ${http}) ÷ 3 = ${result.score.overall} (rounded)`;
  const overallTone: Tone = result.completeness.status === "complete" ? toneForScore(result.score.overall) : "unknown";
  const addresses = Array.isArray(result.dns.addresses) ? result.dns.addresses.map(String).filter(Boolean) : [];

  return {
    findings,
    counts: countFindings(findings),
    costing: findings.filter((finding) => finding.scoreImpact < 0).length,
    categories,
    overall: { value: failed ? null : result.score.overall, uncapped, cap: result.score.cap, provisional, tone: overallTone, explanation },
    coverage: { status: result.completeness.status, complete: result.completeness.complete, total: result.completeness.total, label: coverageLabel(result.completeness.status) },
    timings: timingModel(result),
    addresses,
    posture: failed ? "failed" : provisional ? "partial" : overallTone === "unknown" ? "partial" : overallTone,
  };
}

/** Where in the evidence tabs a finding's first pointer is shown. */
export type EvidenceTab = "dns" | "tls" | "http" | "raw";
export function evidenceTargetFor(finding: Pick<Finding, "category" | "evidence">): { tab: EvidenceTab; id: string } {
  const pointer = finding.evidence.join(" ");
  if (pointer.includes("._meta")) return { tab: finding.category, id: finding.category + "-collector" };
  if (/tls\.(endpoints|attempts|invalidEndpoints|certificatesIdentical|refused)/.test(pointer)) return { tab: "tls", id: "tls-attempts" };
  if (/tls\.(protocol|cipher|alpn|legacyProtocols|legacyOnly)/.test(pointer)) return { tab: "tls", id: "tls-connection" };
  if (pointer.includes("tls.")) return { tab: "tls", id: "tls-certificate" };
  if (/dns\.(dmarc|spf|mtaSts|tlsRpt|caa|dnssec)/.test(pointer)) return { tab: "dns", id: "dns-mail-posture" };
  if (pointer.includes("dns.")) return { tab: "dns", id: "dns-records" };
  if (pointer.includes(".cookies")) return { tab: "http", id: "http-cookie-evidence" };
  if (/\.headers\.(server|x-powered-by)/.test(pointer)) return { tab: "http", id: "http-normalized-headers" };
  if (pointer.includes("headers") || pointer.includes("header")) return { tab: "http", id: "http-header-posture" };
  if (pointer.includes("httpsChain") || pointer.includes("http.http")) return { tab: "http", id: "http-redirect-chain" };
  return { tab: "raw", id: "raw-evidence" };
}

/**
 * Reads the values an evidence pointer names, such as
 * `http.httpsChain[].headers.server` (`[]` visits every array element) or
 * `tls.endpoints[0].problem`. Missing paths resolve to no values.
 */
export function resolveEvidencePointer(result: InspectionResult, pointer: string): unknown[] {
  let current: unknown[] = [result];
  for (const token of pointer.split(".")) {
    const match = /^([^[\]]+)((?:\[\d*\])*)$/.exec(token);
    if (!match) return [];
    const [, name, brackets] = match;
    current = current.flatMap((value) => value !== null && typeof value === "object" && name in value ? [(value as Record<string, unknown>)[name]] : []);
    for (const bracket of brackets.match(/\[\d*\]/g) ?? []) {
      const index = bracket.slice(1, -1);
      current = current.flatMap((value) => !Array.isArray(value) ? [] : index === "" ? value : index in value ? [value[Number(index)]] : []);
    }
    if (!current.length) return [];
  }
  return current;
}
