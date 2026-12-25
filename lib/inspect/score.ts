import type { Category, CollectorStatus, Finding, InspectionScore, ScoreCap } from "./types";

const CATEGORY_ORDER: Category[] = ["dns", "tls", "http"];

/**
 * A critical TLS failure means the host cannot be trusted over HTTPS at all;
 * any other critical finding still rules out a healthy ("green", 90+) score.
 * The caps sit below the UI tone thresholds (red < 75, amber < 90).
 */
export const TLS_CRITICAL_CAP = 49;
export const CRITICAL_CAP = 79;

function clamp(value: number) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

function scoreCap(findings: Finding[]): ScoreCap | null {
  const criticals = findings.filter((finding) => finding.severity === "critical");
  const tlsCritical = criticals.find((finding) => finding.category === "tls");
  if (tlsCritical) return { limit: TLS_CRITICAL_CAP, findingId: tlsCritical.id, reason: "A critical TLS finding caps the overall score at " + TLS_CRITICAL_CAP + "." };
  const critical = criticals[0];
  return critical ? { limit: CRITICAL_CAP, findingId: critical.id, reason: "A critical finding caps the overall score at " + CRITICAL_CAP + "." } : null;
}

/**
 * Scores are calculated per category first, then averaged equally. This keeps
 * one category's findings from being charged again against the global score.
 * Critical findings then cap the overall score so an average can never hide
 * them; the cap is reported with the finding that triggered it.
 *
 * A failed collector leaves its category at 100 because nothing was observed.
 * `provisional` and `unassessed` say so in the score itself, so a consumer that
 * reads only this object does not mistake missing evidence for a perfect result.
 */
export function score(findings: Finding[], collectors: Record<Category, CollectorStatus> = { dns: "ok", tls: "ok", http: "ok" }): InspectionScore {
  const categories: Record<Category, number> = { dns: 100, tls: 100, http: 100 };
  for (const finding of findings) {
    const impact = Number.isFinite(finding.scoreImpact) ? Math.min(0, finding.scoreImpact) : 0;
    categories[finding.category] = clamp(categories[finding.category] + impact);
  }

  const uncapped = clamp(CATEGORY_ORDER.reduce((sum, category) => sum + categories[category], 0) / CATEGORY_ORDER.length);
  const candidate = scoreCap(findings);
  const cap = candidate && candidate.limit < uncapped ? candidate : null;
  const overall = cap ? cap.limit : uncapped;
  const unassessed = CATEGORY_ORDER.filter((category) => collectors[category] === "failed");
  const provisional = CATEGORY_ORDER.some((category) => collectors[category] !== "ok");
  return { overall, uncapped, cap, deductions: 100 - overall, categories, provisional, unassessed };
}
