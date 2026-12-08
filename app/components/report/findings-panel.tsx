import { useMemo, useState } from "react";
import type { Finding } from "@/lib/inspect/types";
import { findingIcon, severityLabel, type FindingFilter } from "./report-utils";

const FILTERS: FindingFilter[] = ["all", "critical", "warning", "info", "good"];
const VISIBLE_BY_DEFAULT = 4;

/** Severity-first findings list with filters; findings arrive already sorted. */
export function FindingsPanel({ findings, onOpenFinding, onCopyChecklist, onOpenRaw }: {
  findings: Finding[];
  onOpenFinding: (finding: Finding, origin: HTMLButtonElement) => void;
  onCopyChecklist: () => void;
  onOpenRaw: () => void;
}) {
  const [filter, setFilter] = useState<FindingFilter>("all");
  const [showAll, setShowAll] = useState(false);
  const filtered = useMemo(() => filter === "all" ? findings : findings.filter((finding) => finding.severity === filter), [findings, filter]);
  const visible = showAll ? filtered : filtered.slice(0, VISIBLE_BY_DEFAULT);
  const counts = useMemo(() => {
    const bySeverity = { all: findings.length, critical: 0, warning: 0, info: 0, good: 0 };
    for (const finding of findings) bySeverity[finding.severity]++;
    return bySeverity;
  }, [findings]);

  return <section className="findings-panel" aria-labelledby="findings-title">
    <header>
      <div>
        <h2 id="findings-title">Findings</h2>
      </div>
      <div className="findings-header-actions">
        <button type="button" onClick={onCopyChecklist}>Copy checklist</button>
        <button type="button" onClick={onOpenRaw}>Open raw report&nbsp; →</button>
      </div>
    </header>
    <div className="finding-filters" role="group" aria-label="Filter findings">
      {FILTERS.map((item) => <button
        type="button"
        key={item}
        className={filter === item ? "active" : ""}
        aria-pressed={filter === item}
        onClick={() => { setFilter(item); setShowAll(true); }}
      >{item === "all" ? "All" : item === "good" ? "Passed" : severityLabel(item)} <span>{counts[item]}</span></button>)}
    </div>
    {visible.length
      ? <div className="findings-grid">
        {visible.map((finding) => <button
          type="button"
          className={"finding-card " + finding.severity}
          key={finding.id}
          onClick={(event) => onOpenFinding(finding, event.currentTarget)}
          aria-label={"Open diagnostic details for " + finding.title}
        >
          <div className={"finding-icon " + finding.severity}>{findingIcon(finding.severity)}</div>
          <div className="finding-body">
            <div className="finding-title">
              <strong>{finding.title}</strong>
              <span className={"pill " + finding.severity}>{severityLabel(finding.severity)}</span>
              {finding.scoreImpact !== 0 && <b className="finding-impact" aria-label={"Score impact " + finding.scoreImpact}>{finding.scoreImpact} pts</b>}
            </div>
            <p>{finding.summary}</p>
            <small>{finding.category.toUpperCase()}</small>
          </div>
          <span className="finding-chevron" aria-hidden="true">›</span>
        </button>)}
      </div>
      : <p className="empty-findings">No findings match this filter.</p>}
    {filtered.length > VISIBLE_BY_DEFAULT && <button type="button" className="show-all-button" onClick={() => setShowAll((show) => !show)}>
      {showAll ? "Show fewer findings" : "Show all " + filtered.length + " findings"}
    </button>}
  </section>;
}
