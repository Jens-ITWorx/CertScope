import { useMemo } from "react";
import { compareReports, hasChanges, scoreBreakdown } from "@/lib/inspect/report-insights";
import type { InspectionResult } from "@/lib/inspect/types";

function signed(value: number) {
  return value > 0 ? "+" + value : String(value);
}

/** Shows every deduction behind each category score, plus any critical cap. */
export function ScoreBreakdown({ result }: { result: InspectionResult }) {
  const breakdown = scoreBreakdown(result);
  const deductionCount = breakdown.reduce((sum, item) => sum + item.deductions.length, 0);
  return <details className="score-breakdown">
    <summary>How this score was calculated <span>{deductionCount ? `${deductionCount} deduction${deductionCount === 1 ? "" : "s"}` : "no deductions"}</span></summary>
    <div className="score-breakdown-grid">
      {breakdown.map((item) => <section key={item.category} aria-label={item.category.toUpperCase() + " score calculation"}>
        <h3>{item.category.toUpperCase()}</h3>
        <ol>
          {result.completeness.collectors[item.category] !== "failed" && <li><span>Start</span><b>100</b></li>}
          {item.deductions.map((deduction) => <li key={deduction.id}><span title={deduction.id}>{deduction.title}</span><b className="negative">{deduction.scoreImpact}</b></li>)}
          <li className="total">
            <span>{item.category.toUpperCase()} score{result.completeness.collectors[item.category] === "partial" ? " (provisional)" : ""}{result.completeness.collectors[item.category] !== "failed" && item.score === 0 && item.deductions.reduce((sum, d) => sum + d.scoreImpact, 100) < 0 ? " (floored at 0)" : ""}</span>
            <b>{result.completeness.collectors[item.category] === "failed" ? "Unavailable" : item.score}</b>
          </li>
        </ol>
      </section>)}
    </div>
    <p className="score-breakdown-total">
      {result.completeness.status === "partial"
        ? <>Provisional average: {result.score.uncapped ?? result.score.overall}/100. Each category starts at 100 and loses points for recorded findings. Missing evidence can leave deductions unobserved.</>
        : <>Overall = ({result.score.categories.dns} + {result.score.categories.tls} + {result.score.categories.http}) ÷ 3 = {result.score.uncapped ?? result.score.overall}</>}
      {result.score.cap ? <> → capped at <b>{result.score.cap.limit}</b> by <code>{result.score.cap.findingId}</code>. {result.score.cap.reason}</> : null}
    </p>
  </details>;
}

/** Summarizes what changed since the previous inspection of the same host in this tab. */
export function ReportChanges({ previous, current }: { previous: InspectionResult; current: InspectionResult }) {
  const comparison = useMemo(() => compareReports(previous, current), [previous, current]);
  const details = <>
    {comparison.lost.length > 0 && <p className="negative">No longer passing: {comparison.lost.map(item => item.title).join(", ")}</p>}
    {comparison.passed.length > 0 && <p className="positive">Now passing: {comparison.passed.map(item => item.title).join(", ")}</p>}
    {comparison.changed.length > 0 && <p>Changed findings: {comparison.changed.map(item => item.title).join(", ")}</p>}
    {comparison.evidence.length > 0 && <p>Changed evidence: {comparison.evidence.join(", ")}</p>}
  </>;
  if (previous.completeness.status !== "complete" || current.completeness.status !== "complete") {
    const observed = comparison.added.filter((finding) => current.completeness.collectors[finding.category] !== "failed");
    const resolved = comparison.resolved.filter((finding) => current.completeness.collectors[finding.category] === "ok");
    return <section className="report-changes" aria-label="Changes since previous inspection">
      <strong>Changes since the previous inspection</strong>
      <p>At least one inspection has incomplete coverage. Score changes cannot be reliably compared.</p>
      {resolved.length > 0 && <p>Resolved: {resolved.map((finding) => finding.title).join(", ")}</p>}
      {observed.length > 0 && <p>New observations: {observed.map((finding) => finding.title).join(", ")}</p>}
      {details}
    </section>;
  }
  if (!hasChanges(comparison)) {
    return <section className="report-changes unchanged" aria-label="Changes since previous inspection"><strong>No changes in compared fields</strong><span>Score and compared findings match the report from {new Date(previous.inspectedAt).toLocaleTimeString()}.</span></section>;
  }
  return <section className="report-changes" aria-label="Changes since previous inspection">
    <strong>Changes since the previous inspection</strong>
    <p>Overall <b className={comparison.overallDelta >= 0 ? "positive" : "negative"}>{signed(comparison.overallDelta)}</b>
      {(["dns", "tls", "http"] as const).filter((category) => comparison.categoryDeltas[category] !== 0).map((category) => <span key={category}> · {category.toUpperCase()} <b className={comparison.categoryDeltas[category] >= 0 ? "positive" : "negative"}>{signed(comparison.categoryDeltas[category])}</b></span>)}
    </p>
    {details}
    {comparison.resolved.length > 0 && <p>Resolved: {comparison.resolved.map((finding) => finding.title).join(", ")}</p>}
    {comparison.added.length > 0 && <p>New: {comparison.added.map((finding) => finding.title).join(", ")}</p>}
  </section>;
}
