import { useRef, useState } from "react";
import { CATEGORIES, type CategoryModel, type ReportModel } from "@/lib/inspect/report-model";
import type { Category, InspectionResult } from "@/lib/inspect/types";
import { points } from "./report-utils";
import { ScoreBreakdown } from "./score-insights";

type Segment = { id: string; title: string; impact: number; severity: string; from: number; to: number };

/** Lays each deduction out from 100 downward, as the rules apply them; clamped at 0. */
function segmentsFor(item: CategoryModel): Segment[] {
  let top = 100;
  return item.deductions.map((deduction) => {
    const from = Math.max(0, top + deduction.scoreImpact);
    const segment = { id: deduction.id, title: deduction.title, impact: deduction.scoreImpact, severity: deduction.severity, from, to: top };
    top = from;
    return segment;
  });
}

const THRESHOLDS = [
  { value: 75, label: "75" },
  { value: 90, label: "90" },
];

/**
 * Score ledger: every category as a 0–100 track where each lost point is
 * a segment that names its finding. Hover reads the exact position in a fixed
 * readout line; clicking a segment opens the finding in the inspector.
 */
export function ScoreLedger({ result, model, selectedFindingId, linkedFindingId, onLinkFinding, onSelectFinding, descriptions, attention, onOpenCategory }: {
  result: InspectionResult;
  model: ReportModel;
  selectedFindingId: string | null;
  linkedFindingId: string | null;
  onLinkFinding: (id: string | null) => void;
  onSelectFinding: (id: string) => void;
  descriptions: Record<Category, string>;
  /** Categories whose status is spelled out because something is not as expected. */
  attention: Record<Category, boolean>;
  onOpenCategory: (category: Category) => void;
}) {
  const plotRef = useRef<HTMLDivElement>(null);
  const [cross, setCross] = useState<{ x: number; value: number; row: string } | null>(null);
  const [hovered, setHovered] = useState<Segment & { category: string } | null>(null);
  const deductionCount = CATEGORIES.reduce((sum, category) => sum + model.categories[category].deductions.length, 0);

  const frame = useRef(0);
  function track(event: React.PointerEvent<HTMLElement>, row: string) {
    if (event.pointerType === "touch" || !plotRef.current) return;
    cancelAnimationFrame(frame.current);
    const { clientX, currentTarget } = event;
    frame.current = requestAnimationFrame(() => {
      if (!plotRef.current || !currentTarget.isConnected) return;
      const plot = plotRef.current.getBoundingClientRect();
      const bounds = currentTarget.getBoundingClientRect();
      const ratio = Math.max(0, Math.min(1, (clientX - bounds.left) / bounds.width));
      setCross({ x: bounds.left - plot.left + ratio * bounds.width, value: Math.round(ratio * 100), row });
    });
  }

  const overall = model.overall;
  const linked = !hovered && linkedFindingId ? CATEGORIES.flatMap((category) => segmentsFor(model.categories[category]).map((segment) => ({ ...segment, category: model.categories[category].label }))).find((segment) => segment.id === linkedFindingId) ?? null : null;
  const shown = hovered ?? linked;
  const readout = shown
    ? <><b>{shown.category}: {shown.title}.</b> <span className="negative">{points(shown.impact)} pts</span>, from {shown.to} to {shown.from}</>
    : cross?.row === "Overall"
      ? <><b>Overall:</b> {overall.explanation}</>
      : cross
        ? <><b>{cross.row}:</b> position {cross.value} of 100</>
      : deductionCount
        ? <>Each category starts at 100. <span className="pointer-hint">Point at a missing piece to read it, click to open it.</span><span className="touch-hint">Tap a missing piece to open it.</span></>
        : CATEGORIES.every((category) => !model.categories[category].observed)
          ? <>No category could be scored: no evidence was observed</>
          : <>Each category starts at 100. No finding lowered a score.</>;

  return <section className="report-section score-ledger" aria-labelledby="ledger-title">
    <header className="section-heading">
      <h2 id="ledger-title">Where the points went</h2>
    </header>
    <div className="ledger-plot" ref={plotRef} onPointerLeave={() => { cancelAnimationFrame(frame.current); setCross(null); setHovered(null); }}>
      <div className="ledger-scale" aria-hidden="true">
        <span className="ledger-scale-label" />
        <span className="ledger-scale-track">{[0, 50, 75, 90, 100].map((value) => <i key={value} data-value={value} style={{ left: value + "%" }} className={THRESHOLDS.some((threshold) => threshold.value === value) ? "threshold" : ""}>{value}</i>)}</span>
      </div>
      {CATEGORIES.map((category) => {
        const item = model.categories[category];
        const segments = segmentsFor(item);
        return <div key={category} className={`ledger-row ink-${category} tone-${item.tone}`}>
          <button type="button" className={`rail-category ${category}`} onClick={() => onOpenCategory(category)} aria-label={`View ${item.label} evidence, ${item.observed ? `score ${item.score} out of 100` : "score unavailable"}. ${descriptions[category]}`}>
            <span>{item.label}</span><strong>{item.observed ? item.score : "—"}</strong>
            {(attention[category] || item.floored) && <em>{item.floored ? "Floored at 0" : descriptions[category]}</em>}
          </button>
          <div className="ledger-track" onPointerMove={(event) => track(event, item.label)} role="group" aria-label={item.observed
            ? `${item.label} ${item.score} of 100${item.deductions.length ? `, ${item.deductions.map((deduction) => `${deduction.title} ${deduction.scoreImpact}`).join(", ")}` : ", no deductions"}${item.provisional ? ", provisional" : ""}`
            : `${item.label} not observed: the collector failed`}>
            {item.observed
              ? <>
                <span className="ledger-kept" style={{ width: item.score + "%" }} />
                {segments.map((segment, index) => <button type="button" key={segment.id}
                  className={`ledger-cut severity-${segment.severity}${selectedFindingId === segment.id ? " selected" : ""}${linkedFindingId === segment.id ? " linked" : ""}`}
                  style={{ left: segment.from + "%", width: Math.max(0.6, segment.to - segment.from) + "%", "--i": index } as React.CSSProperties}
                  aria-label={`Inspect ${segment.title}, ${segment.impact} points`}
                  onPointerEnter={() => { setHovered({ ...segment, category: item.label }); onLinkFinding(segment.id); }}
                  onPointerLeave={() => { setHovered(null); onLinkFinding(null); }}
                  onFocus={() => { setHovered({ ...segment, category: item.label }); onLinkFinding(segment.id); }}
                  onBlur={() => { setHovered(null); onLinkFinding(null); }}
                  onClick={() => onSelectFinding(segment.id)}>{segment.to - segment.from >= 5 && <span aria-hidden="true">{points(segment.impact)}</span>}</button>)}
              </>
              : <span className="ledger-missing">No evidence, not scored</span>}
          </div>
        </div>;
      })}
      <div className={`ledger-row overall tone-${overall.tone}`}>
        <span className="ledger-label"><span>Overall</span><strong className="ledger-value">{overall.value === null ? "—" : overall.value}</strong></span>
        <div className="ledger-track" onPointerMove={(event) => track(event, "Overall")} role="img" aria-label={overall.value === null ? "Overall score unavailable" : `Overall ${overall.value} of 100${overall.cap ? `, capped from ${overall.uncapped} by ${overall.cap.findingId}` : ""}`}>
          {overall.value !== null && <>
            <span className="ledger-kept" style={{ width: overall.value + "%" }} />
            {overall.cap && <span className="ledger-cap" style={{ left: overall.value + "%", width: overall.uncapped - overall.value + "%" }} title={overall.cap.reason} />}
          </>}
        </div>
      </div>
      {cross && <span className="ledger-crosshair" aria-hidden="true" style={{ left: cross.x }} />}
    </div>
    <p className="ledger-readout">{readout}</p>
    {overall.cap && <p className="ledger-cap-note"><span className="severity-mark critical" aria-hidden="true" />Capped at <b>{overall.cap.limit}</b> from an average of {overall.uncapped}. {overall.cap.reason}</p>}
    {result.completeness.status !== "failed" && <ScoreBreakdown result={result} />}
  </section>;
}
