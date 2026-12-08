import type { CollectorStatus, InspectionResult } from "./types";

/**
 * Process-local counters for operators. Nothing here identifies a target or a
 * client: no hostnames, addresses or findings text, only aggregate outcomes.
 */
export type InspectionOutcome = "ok" | "input_error" | "resolution_error" | "rate_limited" | "capacity" | "cross_site" | "aborted" | "error";

const DURATION_BUCKETS_MS = [1_000, 2_500, 5_000, 10_000, 20_000];
const outcomes = new Map<InspectionOutcome, number>();
const collectorStatuses = new Map<string, number>();
const durationBuckets = new Array<number>(DURATION_BUCKETS_MS.length).fill(0);
let durationCount = 0;
let durationSumMs = 0;

export function recordOutcome(outcome: InspectionOutcome) {
  outcomes.set(outcome, (outcomes.get(outcome) ?? 0) + 1);
}

export function recordInspection(result: InspectionResult, durationMs: number) {
  recordOutcome("ok");
  durationCount += 1;
  durationSumMs += durationMs;
  DURATION_BUCKETS_MS.forEach((limit, index) => {
    if (durationMs <= limit) durationBuckets[index] += 1;
  });
  for (const [collector, status] of Object.entries(result.completeness.collectors) as Array<[string, CollectorStatus]>) {
    const key = collector + ":" + status;
    collectorStatuses.set(key, (collectorStatuses.get(key) ?? 0) + 1);
  }
}

/** One structured line per completed inspection, deliberately without the hostname. */
export function inspectionLogLine(result: InspectionResult, durationMs: number) {
  const count = (severity: string) => result.findings.filter((finding) => finding.severity === severity).length;
  return JSON.stringify({
    event: "inspection",
    durationMs,
    timings: result.timings ?? null,
    completeness: result.completeness.status,
    collectors: result.completeness.collectors,
    score: result.score.overall,
    capped: Boolean(result.score.cap),
    findings: { critical: count("critical"), warning: count("warning"), info: count("info"), good: count("good") },
  });
}

export function prometheusText() {
  const lines = [
    "# HELP certscope_inspections_total Inspection requests by outcome.",
    "# TYPE certscope_inspections_total counter",
    ...[...outcomes].map(([outcome, value]) => `certscope_inspections_total{outcome="${outcome}"} ${value}`),
    "# HELP certscope_collector_status_total Completed inspections by collector and status.",
    "# TYPE certscope_collector_status_total counter",
    ...[...collectorStatuses].map(([key, value]) => {
      const [collector, status] = key.split(":");
      return `certscope_collector_status_total{collector="${collector}",status="${status}"} ${value}`;
    }),
    "# HELP certscope_inspection_duration_ms Wall-clock duration of completed inspections.",
    "# TYPE certscope_inspection_duration_ms histogram",
    ...DURATION_BUCKETS_MS.map((limit, index) => `certscope_inspection_duration_ms_bucket{le="${limit}"} ${durationBuckets[index]}`),
    `certscope_inspection_duration_ms_bucket{le="+Inf"} ${durationCount}`,
    `certscope_inspection_duration_ms_sum ${durationSumMs}`,
    `certscope_inspection_duration_ms_count ${durationCount}`,
  ];
  return lines.join("\n") + "\n";
}

/** Test helper: metrics are process-local and otherwise live for the process lifetime. */
export function resetMetrics() {
  outcomes.clear();
  collectorStatuses.clear();
  durationBuckets.fill(0);
  durationCount = 0;
  durationSumMs = 0;
}
