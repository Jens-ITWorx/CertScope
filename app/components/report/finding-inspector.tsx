import { useEffect, useRef, useState, type RefObject } from "react";
import { resolveEvidencePointer } from "@/lib/inspect/report-model";
import type { Finding, InspectionResult } from "@/lib/inspect/types";
import { ChevronIcon, CloseIcon, points, severityLabel } from "./report-utils";

export const SHORTCUTS: Array<[string, string]> = [
  ["J / K", "Next / previous finding"],
  ["1 – 5", "Overview, DNS, TLS, HTTP, Raw"],
  ["Esc", "Close the inspector"],
  ["/", "Inspect another host"],
  ["M", "Motion on / off"],
  ["P", "Presentation mode"],
  ["?", "Show these shortcuts"],
];

function shown(value: unknown) {
  if (value === null || value === undefined) return "Not present";
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 1);
  return text.length > 320 ? text.slice(0, 320) + "…" : text;
}

/**
 * The right-hand slot. It exists only while a finding is selected (the column
 * collapses otherwise) and shows the finding, the values its evidence pointers
 * resolve to in this report, and the recommended action.
 */
export function FindingInspector({ onStep, onCopy, result, finding, position, closeRef, onClose, onViewEvidence, onOpenRaw }: {
  onStep: (direction: 1 | -1) => void;
  onCopy: (label: string, value: string) => Promise<boolean>;
  result: InspectionResult;
  finding: Finding | null;
  position: { index: number; total: number } | null;
  closeRef: RefObject<HTMLButtonElement | null>;
  onClose: () => void;
  onViewEvidence: (finding: Finding) => void;
  onOpenRaw: () => void;
}) {
  const panel = useRef<HTMLElement>(null);
  const dragStart = useRef<number | null>(null);
  const [copyNotice, setCopyNotice] = useState("");
  const [modal, setModal] = useState(false);
  const open = Boolean(finding);
  useEffect(() => {
    if (!open) return;
    const narrow = window.matchMedia("(max-width: 1179px)");
    const update = () => setModal(narrow.matches);
    update();
    narrow.addEventListener("change", update);
    return () => narrow.removeEventListener("change", update);
  }, [open]);
  useEffect(() => {
    if (!modal || !open) return;
    const background = document.querySelectorAll<HTMLElement>(".app-topbar, .app-footer, .report-main-header, .report-main, .inspection-progress");
    background.forEach(element => { element.inert = true; });
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    panel.current?.querySelector("button")?.focus();
    return () => {
      background.forEach(element => { element.inert = false; });
      document.body.style.overflow = overflow;
    };
  }, [modal, open]);
  if (!finding) return null;
  return <section ref={panel} role={modal ? "dialog" : "region"} aria-modal={modal || undefined}
    onKeyDown={event => {
      if (!modal || event.key !== "Tab") return;
      const buttons = event.currentTarget.querySelectorAll("button");
      const first = buttons[0], last = buttons[buttons.length - 1];
      if (event.shiftKey ? event.target === first : event.target === last) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      }
    }}
    className={"finding-inspector open ink-" + finding.category + " severity-" + finding.severity} aria-labelledby="diagnostic-title">
    <span className="sheet-grabber" aria-hidden="true"
      onPointerDown={event => { dragStart.current = event.clientY; event.currentTarget.setPointerCapture(event.pointerId); }}
      onPointerUp={event => { if (dragStart.current !== null && event.clientY - dragStart.current > 55) onClose(); dragStart.current = null; }}
      onPointerCancel={() => { dragStart.current = null; }} />
    <div className="inspector-content" key={finding.id}>
    <header>
      <div>
        <p className="micro-label"><span className={"severity-mark " + finding.severity} aria-hidden="true" />{finding.severity === "good" ? "Passed" : severityLabel(finding.severity)}<span className="ink-tag">{finding.category.toUpperCase()}</span></p>
        <h2 id="diagnostic-title">{finding.title}</h2>
      </div>
      <button ref={closeRef} type="button" className="icon-button" aria-label="Close diagnostic details" onClick={onClose}><CloseIcon /></button>
    </header>
    <p className="inspector-summary">{finding.summary}</p>
    <dl className="inspector-facts">
      <div><dt>Score impact</dt><dd className={finding.scoreImpact < 0 ? "negative" : ""}>{finding.scoreImpact ? `${points(finding.scoreImpact)} pts` : "None"}</dd></div>
      <div><dt>Finding ID</dt><dd><code>{finding.id}</code></dd></div>
    </dl>
    {finding.remediation && <section className="inspector-block">
      <h3 className="micro-label">Recommended action</h3>
      <p className="remedy">{finding.remediation}</p>
    </section>}
    <section className="inspector-block">
      <h3 className="micro-label">Evidence in this report</h3>
      {finding.evidence.length
        ? <ul className="evidence-pointers">{finding.evidence.map((pointer) => {
          const values = resolveEvidencePointer(result, pointer);
          return <li key={pointer}>
            <code className="pointer">{pointer}</code>
            {values.length
              ? values.map((value, index) => <pre key={index} className={value === null || value === undefined ? "absent" : ""}>{shown(value)}</pre>)
              : <pre className="absent">No value recorded at this path</pre>}
          </li>;
        })}</ul>
        : <p className="inspector-note">No evidence pointer was recorded.</p>}
    </section>
    <p className="sr-only" aria-live="polite">{copyNotice === finding.id ? "Finding copied" : ""}</p>
    <div className="inspector-actions">
      <button type="button" className="primary-button" onClick={() => onViewEvidence(finding)}>View evidence</button>
      <button type="button" className="text-button" onClick={onOpenRaw}>Open raw evidence</button>
      <button type="button" className="text-button" onClick={async () => {
        const copied = await onCopy("Finding", [result.host, finding.title, finding.summary, finding.remediation, ...finding.evidence].filter(Boolean).join("\n"));
        if (copied) { setCopyNotice(finding.id); window.setTimeout(() => setCopyNotice(""), 2400); }
        else if (modal) onClose();
      }}>Copy finding</button>
    </div>
    {position && position.total > 1 && <div className="inspector-steps">
      <button className="text-button step-previous" type="button" onClick={() => onStep(-1)}><ChevronIcon />Previous</button>
      <span className="inspector-position">{position.index} of {position.total}</span>
      <button className="text-button step-next" type="button" onClick={() => onStep(1)}>Next<ChevronIcon /></button>
    </div>}
    </div>
  </section>;
}

/** The shortcut reference, opened from the tab bar or with "?". Native popover: Esc and outside clicks close it. */
export function ShortcutsPopover({ enabled }: { enabled: boolean }) {
  return <>
    <button type="button" className="shortcuts-button" popoverTarget="shortcuts-popover" aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)"><kbd>?</kbd></button>
    <div id="shortcuts-popover" popover="auto" className="shortcuts-popover" role="dialog" aria-label="Keyboard shortcuts">
      <p className="micro-label">Keyboard shortcuts</p>
      {!enabled && <p>Single-key shortcuts are off. Only Esc works. Switch them on with Shortcuts at the foot of the page.</p>}
      <dl className="shortcut-list">
        {SHORTCUTS.map(([keys, action]) => <div key={keys}><dt><kbd>{keys}</kbd></dt><dd>{action}</dd></div>)}
      </dl>
    </div>
  </>;
}
