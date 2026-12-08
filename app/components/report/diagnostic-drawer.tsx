import type { RefObject } from "react";
import type { Finding } from "@/lib/inspect/types";
import { CloseIcon, severityLabel } from "./report-utils";

/**
 * The modal detail view for one finding. Focus trapping, background inertness
 * and focus return are owned by ReportView, which holds the refs.
 */
export function DiagnosticDrawer({ finding, dialogRef, closeRef, onClose, onViewEvidence, onOpenRaw }: {
  finding: Finding;
  dialogRef: RefObject<HTMLElement | null>;
  closeRef: RefObject<HTMLButtonElement | null>;
  onClose: () => void;
  onViewEvidence: (finding: Finding) => void;
  onOpenRaw: () => void;
}) {
  return <div className="drawer-backdrop" role="presentation" onMouseDown={onClose}>
    <aside
      ref={dialogRef}
      className="diagnostic-drawer"
      role="dialog"
      aria-modal="true"
      aria-labelledby="diagnostic-title"
      aria-describedby="diagnostic-summary"
      tabIndex={-1}
      onMouseDown={(event) => event.stopPropagation()}
    >
      <header>
        <div>
          <p className="drawer-kicker">Diagnostic detail</p>
          <h2 id="diagnostic-title">{finding.title}</h2>
        </div>
        <button ref={closeRef} type="button" className="drawer-close" aria-label="Close diagnostic details" onClick={onClose}><CloseIcon /></button>
      </header>
      <span className={"pill " + finding.severity}>{severityLabel(finding.severity)}</span>
      <p id="diagnostic-summary" className="drawer-summary">{finding.summary}</p>
      <dl className="drawer-facts">
        <div><dt>Category</dt><dd>{finding.category.toUpperCase()}</dd></div>
        <div><dt>Score impact</dt><dd>{finding.scoreImpact > 0 ? "+" : ""}{finding.scoreImpact}</dd></div>
      </dl>
      <section>
        <h3>Evidence pointers</h3>
        <ul className="evidence-pointers">
          {finding.evidence.length
            ? finding.evidence.map((pointer) => <li key={pointer}><code>{pointer}</code></li>)
            : <li>No evidence pointer was recorded.</li>}
        </ul>
        <p className="drawer-note">View evidence opens the structured location when a stable pointer is available, otherwise Raw.</p>
      </section>
      <section>
        <h3>Recommended action</h3>
        <div className="remedy-box">{finding.remediation ?? "No action required."}</div>
      </section>
      <div className="drawer-actions">
        <button type="button" className="drawer-evidence-button" onClick={() => onViewEvidence(finding)}>View evidence</button>
        <button type="button" className="drawer-raw-button" onClick={onOpenRaw}>Open raw evidence</button>
      </div>
    </aside>
  </div>;
}
