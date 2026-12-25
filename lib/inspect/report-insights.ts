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
  lost: Finding[];
  passed: Finding[];
  changed: Finding[];
  evidence: string[];
};

/** Compares two reports for the same host by stable finding ID. */
export function compareReports(previous: InspectionResult, current: InspectionResult): ReportComparison {
  const before = new Map(previous.findings.map(item => [item.id, item]));
  const comparable = (category: Category) => previous.completeness.collectors[category] === "ok" && current.completeness.collectors[category] === "ok";
  const evidence: string[] = [];
  if (comparable("dns") && JSON.stringify([...previous.addresses].sort()) !== JSON.stringify([...current.addresses].sort())) evidence.push("IP addresses");
  for (const [category, keys] of [
    ["dns", ["cname", "mx", "ns", "txt", "dmarc", "caa"]],
    ["tls", ["fingerprint256", "validFrom", "validTo", "issuer", "protocol", "subjectaltname"]],
    ["http", ["finalUrl", "httpsChain", "httpRedirectsToHttps"]],
  ] as const) {
    if (!comparable(category)) continue;
    const value = (report: InspectionResult, key: string) => {
      const field = (report[category] as Record<string, unknown>)[key];
      return JSON.stringify(category === "dns" && Array.isArray(field) ? field.map(item => JSON.stringify(item)).sort() : field);
    };
    for (const key of keys) {
      if (value(previous, key) !== value(current, key)) evidence.push(category.toUpperCase() + " · " + key);
    }
  }
  const currentIds = new Set(current.findings.map((finding) => finding.id));
  return {
    overallDelta: current.score.overall - previous.score.overall,
    categoryDeltas: Object.fromEntries(CATEGORIES.map((category) => [category, current.score.categories[category] - previous.score.categories[category]])) as Record<Category, number>,
    added: current.findings.filter(item => item.severity !== "good" && (!before.has(item.id) || before.get(item.id)?.severity === "good")),
    resolved: previous.findings.filter(item => comparable(item.category) && item.severity !== "good" && !currentIds.has(item.id)),
    lost: previous.findings.filter(item => comparable(item.category) && item.severity === "good" && !currentIds.has(item.id)),
    passed: current.findings.filter(item => comparable(item.category) && item.severity === "good" && before.get(item.id)?.severity !== "good"),
    changed: current.findings.filter(item => {
      const old = before.get(item.id);
      return old && comparable(item.category) && (old.title !== item.title || old.summary !== item.summary || old.severity !== item.severity || old.scoreImpact !== item.scoreImpact);
    }),
    evidence,
  };
}

export function hasChanges(comparison: ReportComparison) {
  return [comparison.lost, comparison.passed, comparison.changed, comparison.evidence].some(items => items.length > 0) || comparison.overallDelta !== 0 || comparison.added.length > 0 || comparison.resolved.length > 0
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
