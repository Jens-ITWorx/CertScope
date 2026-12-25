import { CATEGORIES } from "@/lib/inspect/report-model";
import type { Category, Finding, Severity } from "@/lib/inspect/types";
import type { FindingCounts } from "@/lib/inspect/report-model";
import { points, SearchIcon, severityLabel, type FindingFilter } from "./report-utils";

const SEVERITY_FILTERS: FindingFilter[] = ["all", "critical", "warning", "info", "good"];
export type CategoryLens = "all" | Category;

/**
 * Findings: a severity-first list. The lenses narrow it; their counts are
 * computed from the same list they filter, so they always add up.
 */
export function FindingsPanel({ query, onSearch, findings, total, failed, counts, severity, category, categoryCounts, selectedFindingId, linkedFindingId, onLinkFinding, onSeverity, onCategory, onOpenFinding, onCopyChecklist, onOpenRaw }: {
  query: string;
  onSearch: (value: string) => void;
  /** Findings after both lenses. */
  findings: Finding[];
  /** Findings in the report before any lens. */
  total: number;
  /** True when no collector returned evidence. */
  failed: boolean;
  /** Severity counts within the active category lens. */
  counts: FindingCounts;
  severity: FindingFilter;
  category: CategoryLens;
  categoryCounts: Record<CategoryLens, number>;
  selectedFindingId: string | null;
  linkedFindingId: string | null;
  onLinkFinding: (id: string | null) => void;
  onSeverity: (filter: FindingFilter) => void;
  onCategory: (lens: CategoryLens) => void;
  onOpenFinding: (finding: Finding, origin: HTMLButtonElement) => void;
  onCopyChecklist: () => void;
  onOpenRaw: () => void;
}) {
  return <section className="report-section findings-panel" aria-labelledby="findings-title">
    <header className="section-heading">
      <h2 id="findings-title">Findings</h2>
      {total > 0 && <div className="findings-header-actions">
        <button type="button" className="text-button" onClick={onCopyChecklist}>Copy checklist</button>
        <button type="button" className="text-button" onClick={onOpenRaw}>Open raw report</button>
      </div>}
    </header>
    {total > 0 && <div className="finding-lenses">
      <div className="finding-search"><SearchIcon /><input type="search" aria-label="Search findings" placeholder="Search findings" value={query} onChange={event => onSearch(event.target.value)} /></div>
      <div className="lens-group" role="group" aria-label="Filter findings">
        {SEVERITY_FILTERS.filter((item) => item === "all" || item === severity || counts[item] > 0).map((item) => <button type="button" key={item} className={"lens" + (severity === item ? " active" : "")} aria-pressed={severity === item} onClick={() => onSeverity(item)}>
          {item === "all" ? "All" : item === "good" ? "Passed" : severityLabel(item as Severity)} <span className="lens-count">{counts[item]}</span>
        </button>)}
      </div>
      <div className="lens-group" role="group" aria-label="Filter findings by category">
        {(["all", ...CATEGORIES] as CategoryLens[]).filter((item) => item === "all" || item === category || categoryCounts[item] > 0).map((item) => <button type="button" key={item} className={"lens" + (item === "all" ? "" : " ink-" + item) + (category === item ? " active" : "")} aria-pressed={category === item} onClick={() => onCategory(item)}>
          {item === "all" ? "All areas" : item.toUpperCase()} <span className="lens-count">{categoryCounts[item]}</span>
        </button>)}
      </div>
    </div>}
    {findings.length
      ? <ul className="finding-list">
        {findings.map((finding) => <li key={finding.id}>
          <button
            type="button"
            id={"finding-row-" + finding.id}
            className={"finding-row ink-" + finding.category + " " + finding.severity + (selectedFindingId === finding.id ? " selected" : "") + (linkedFindingId === finding.id ? " linked" : "")}
            style={{ viewTransitionName: "finding-" + finding.id.replace(/[^a-zA-Z0-9_-]/g, "-") }}
            onPointerEnter={() => onLinkFinding(finding.id)}
            onPointerLeave={() => onLinkFinding(null)}
            onFocus={() => onLinkFinding(finding.id)}
            onBlur={() => onLinkFinding(null)}
            onClick={(event) => onOpenFinding(finding, event.currentTarget)}
            aria-label={"Open diagnostic details for " + finding.title}
            aria-current={selectedFindingId === finding.id ? "true" : undefined}
          >
            <span className={"finding-impact" + (finding.scoreImpact < 0 ? " negative" : "")}>{finding.scoreImpact === 0 ? <span className={"severity-mark " + finding.severity} aria-hidden="true" /> : points(finding.scoreImpact)}</span>
            <span className="finding-title">{finding.title}</span>
            <span className="finding-meta"><span>{finding.severity === "good" ? "Passed" : severityLabel(finding.severity)}</span><span className="ink-tag">{finding.category.toUpperCase()}</span></span>
          </button>
        </li>)}
      </ul>
      : total === 0
        ? <div className="empty-state"><strong>No findings.</strong><span>{failed ? "The collectors returned no evidence, so no rule could be evaluated. Re-inspect to try again." : "No rule raised a finding for this host."}</span></div>
        : <div className="empty-state"><strong>No findings match these lenses.</strong><span>{query ? "Try another search or clear the field." : "Choose All and All areas to widen the list."}</span></div>}
  </section>;
}
