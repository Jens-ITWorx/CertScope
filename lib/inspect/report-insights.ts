import type { Category, Finding, InspectionResult } from "./types";

const CATEGORIES: Category[] = ["dns", "tls", "http"];

export type CategoryBreakdown = {
  category: Category;
  deductions: Array<Pick<Finding, "id" | "title" | "scoreImpact">>;
  /** The reported category score (deductions are clamped at zero). */
  score: number;
};

/** Every score change, per category, in the order the rules ranked them. */
export function scoreBreakdown(result: InspectionResult): CategoryBreakdown[] {
  return CATEGORIES.map((category) => ({
    category,
    deductions: result.findings
      .filter((finding) => finding.category === category && finding.scoreImpact < 0)
      .map(({ id, title, scoreImpact }) => ({ id, title, scoreImpact })),
    score: result.score.categories[category],
  }));
}

export type ReportComparison = {
  overallDelta: number;
  categoryDeltas: Record<Category, number>;
  added: Finding[];
  resolved: Finding[];
};

/** Compares two reports for the same host by stable finding ID. */
export function compareReports(previous: InspectionResult, current: InspectionResult): ReportComparison {
  const previousIds = new Set(previous.findings.map((finding) => finding.id));
  const currentIds = new Set(current.findings.map((finding) => finding.id));
  return {
    overallDelta: current.score.overall - previous.score.overall,
    categoryDeltas: Object.fromEntries(CATEGORIES.map((category) => [category, current.score.categories[category] - previous.score.categories[category]])) as Record<Category, number>,
    added: current.findings.filter((finding) => !previousIds.has(finding.id)),
    resolved: previous.findings.filter((finding) => !currentIds.has(finding.id)),
  };
}

export function hasChanges(comparison: ReportComparison) {
  return comparison.overallDelta !== 0 || comparison.added.length > 0 || comparison.resolved.length > 0
    || CATEGORIES.some((category) => comparison.categoryDeltas[category] !== 0);
}

/** A paste-ready task list of actionable findings, most severe first. */
export function remediationChecklist(result: InspectionResult) {
  const actionable = result.findings.filter((finding) => finding.remediation && (finding.scoreImpact < 0 || finding.severity === "critical" || finding.severity === "warning"));
  const lines = ["CertScope remediation checklist — " + result.host + " (" + result.inspectedAt + ")", ""];
  if (!actionable.length) lines.push("No actionable findings.");
  for (const finding of actionable) {
    lines.push("- [ ] " + finding.title + " (" + finding.id + ", " + finding.severity + ", " + finding.scoreImpact + ")");
    lines.push("      " + finding.remediation);
  }
  return lines.join("\n");
}
