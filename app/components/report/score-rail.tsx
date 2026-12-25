import { useState, type ReactNode } from "react";
import { CATEGORIES, type ReportModel } from "@/lib/inspect/report-model";
import type { InspectionResult } from "@/lib/inspect/types";
import { Seal } from "../seal";
import { collectorLabel, formatInspectedAt, type Tab } from "./report-utils";

/**
 * The head of every tab: who was inspected and what the seal says. The overview
 * prints it on paper; an evidence tab prints it on a plane of that collector's ink.
 */
export function ScoreRail({ tab, linkedFindingId, result, model, isDemo, headingRef, children }: {
  tab: Tab;
  /** Finding hovered or open anywhere in the workspace: its piece of the seal lights up. */
  linkedFindingId: string | null;
  result: InspectionResult;
  model: ReportModel;
  isDemo: boolean;
  headingRef: React.RefObject<HTMLHeadingElement | null>;
  children?: ReactNode;
}) {
  const { overall, coverage } = model;
  const category = tab === "dns" || tab === "tls" || tab === "http" ? model.categories[tab] : null;
  const overview = tab === "overview";
  const value = category ? (category.observed ? category.score : null) : overall.value;
  return <section className={"score-rail" + (overview ? "" : " plane") + (category ? " only-" + tab + " ink-" + tab : "")} aria-label="Report summary">
    <div className="rail-identity">
      <p className="micro-label">{isDemo ? "Deterministic demo report" : "Live inspection report"}</p>
      <h2 ref={headingRef} tabIndex={-1} title={result.host} style={{ "--len": Math.max(11, result.host.length) } as React.CSSProperties}>{result.host}</h2>
      {children}
      {overview && <p className={"rail-coverage " + coverage.status}>{coverage.label}, {coverage.complete} of {coverage.total} collectors, {formatInspectedAt(result.inspectedAt).replace(/ local$/, "")}</p>}
    </div>
    <div className={"rail-overall tone-" + overall.tone}>
      <Seal host={result.host} model={model} linkedFindingId={linkedFindingId}>
        <strong className={value === null ? "no-score" : value === 100 ? "three-digits" : undefined}>{value === null ? "No score" : <>{value}<small>/ 100</small></>}</strong>
      </Seal>
      {overview && <p>
        <span className="micro-label">{overall.provisional ? "Provisional posture" : "Overall posture"}</span>
        <em className={overall.cap || overall.value === null || overall.provisional ? "" : "sr-only"}>{overall.explanation}</em>
      </p>}
    </div>
  </section>;
}

/** How the evidence was collected: order, timings and addresses. */
export function CollectionDetails({ result, model }: { result: InspectionResult; model: ReportModel }) {
  const [showAllAddresses, setShowAllAddresses] = useState(false);
  const { timings, addresses } = model;
  return <details className="report-section rail-details">
    <summary className="section-heading"><h2>Addresses and timing</h2><span className="section-aside">{timings ? `Took ${(timings.totalMs / 1_000).toFixed(1)} seconds` : ""}</span></summary>
    <dl className="rail-facts">
      <div className="rail-chain">
        <dt>Collectors</dt>
        <dd>
          <ol className="collector-timeline" aria-label={timings ? `DNS ${timings.segments[0].durationMs} ms, then TLS ${timings.segments[1].durationMs} ms and HTTP ${timings.segments[2].durationMs} ms in parallel` : "Collector order: DNS, then TLS and HTTP in parallel"}>
            {CATEGORIES.map((category) => {
              const segment = timings?.segments.find((item) => item.category === category);
              const status = result.completeness.collectors[category];
              return <li key={category} className={`ink-${category} collector-${status}`}>
                <span className="timeline-label"><span className="collector-dot" aria-hidden="true" />{category.toUpperCase()}</span>
                <span className="timeline-track" aria-hidden="true">{segment && timings && <span style={{ left: (segment.startMs / timings.scaleMs) * 100 + "%", width: Math.max(1, (segment.durationMs / timings.scaleMs) * 100) + "%" }} />}</span>
                <span className="timeline-value">{segment ? `${segment.durationMs} ms` : collectorLabel(status)}</span>
              </li>;
            })}
          </ol>
          <span className="rail-sub">{timings ? "TLS and HTTP ran in parallel after DNS" : "Timings are not part of this report"}</span>
        </dd>
      </div>
      <div>
        <dt>Addresses</dt>
        <dd className="address-list">{addresses.length ? <>
          {(showAllAddresses ? addresses : addresses.slice(0, 3)).map((address) => <span key={address}>{address}</span>)}
          {addresses.length > 3 && <button type="button" className="inline-expand" onClick={() => setShowAllAddresses((show) => !show)}>{showAllAddresses ? "Show fewer addresses" : `+${addresses.length - 3} more`}</button>}
        </> : "Unavailable"}</dd>
      </div>
      <div><dt>Last inspected</dt><dd title={result.inspectedAt}>{formatInspectedAt(result.inspectedAt)}</dd></div>
    </dl>
  </details>;
}
