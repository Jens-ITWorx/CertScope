"use client";

import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import "./report-workspace.css";
import { inspectionToMarkdown } from "@/lib/inspect/report";
import { remediationChecklist } from "@/lib/inspect/report-insights";
import { reportPath } from "@/lib/inspect/report-location";
import { buildReportModel, CATEGORIES, countFindings, evidenceTargetFor } from "@/lib/inspect/report-model";
import { ReportChanges } from "./components/report/score-insights";
import { analyzeHeaders, type HeaderMap } from "@/lib/inspect/headers";
import { statusForHttp } from "@/lib/inspect/http-status";
import type { Category, Finding, InspectionResult } from "@/lib/inspect/types";
import { isTypingTarget } from "./components/preferences";
import { ReportActions } from "./components/report/report-actions";
import { FindingInspector, ShortcutsPopover } from "./components/report/finding-inspector";
import { withViewTransition } from "./components/motion";
import { FindingsPanel, type CategoryLens } from "./components/report/findings-panel";
import { ScoreLedger } from "./components/report/score-ledger";
import { CollectionDetails, ScoreRail } from "./components/report/score-rail";
import { SummaryCards } from "./components/report/summary-cards";
import { CollectorFailure, DnsEvidence, JsonText, HttpEvidence, TlsEvidence } from "./components/report/evidence-views";
import {
  type FindingFilter,
  type Tab,
  collectorMeta,
  downloadText,
  finiteNumber,
  isRecord,
  tabs,
  terminalHttpsResult,
} from "./components/report/report-utils";

/** Width at which the inspector is a fixed third column instead of an overlay. */
const INSPECTOR_DOCKED = "(min-width: 1180px)";

function headerRows(http: Record<string, unknown>) {
  const terminal = terminalHttpsResult(http);
  return terminal && isRecord(terminal.headers) ? terminal.headers as HeaderMap : null;
}

export function ReportView({ result, previous = null, source, shortcuts, isLoading = false, requestError, onReinspect, onInspectAnother }: {
  result: InspectionResult;
  /** The prior live report for this host in this tab, for a change summary. */
  previous?: InspectionResult | null;
  source: "demo" | "live";
  /** Whether single-key shortcuts are switched on. */
  shortcuts: boolean;
  isLoading?: boolean;
  requestError: { requestedHost: string; message: string } | null;
  onReinspect: (host: string) => void;
  onInspectAnother: (host: string) => void;
}) {
  const isDemo = source === "demo";
  const model = useMemo(() => buildReportModel(result), [result]);
  const [tab, setTab] = useState<Tab>("overview");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  /** The finding under the pointer or focus anywhere: its row, ledger segment and rail category light up together. */
  const [linkedFindingId, setLinkedFindingId] = useState<string | null>(null);
  /** True for the first moments of a new report: the entrance choreography plays once, not on every tab return. */
  const [arriving, setArriving] = useState(true);
  useEffect(() => {
    const timer = window.setTimeout(() => setArriving(false), 2_200);
    return () => window.clearTimeout(timer);
  }, []);
  const [severityLens, setSeverityLens] = useState<FindingFilter>("all");
  const [categoryLens, setCategoryLens] = useState<CategoryLens>("all");
  const [showAllIssues, setShowAllIssues] = useState(false);
  const [wrapRaw, setWrapRaw] = useState(false);
  const [highlightedEvidence, setHighlightedEvidence] = useState<string | null>(null);
  const [inspectAnotherOpen, setInspectAnotherOpen] = useState(false);
  const [nextHost, setNextHost] = useState("");
  const hostInputRef = useRef<HTMLInputElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [statusMessage, setStatusMessage] = useState("");
  const [manualCopy, setManualCopy] = useState<{ label: string; value: string } | null>(null);
  const manualCopyRef = useRef<HTMLTextAreaElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const originatingFindingRef = useRef<HTMLElement | null>(null);

  const [query, setQuery] = useState("");
  const matches = useMemo(() => {
    const term = query.trim().toLowerCase();
    return term ? model.findings.filter(item => [item.title, item.category, item.id, item.summary, item.remediation, ...item.evidence].join(" ").toLowerCase().includes(term)) : model.findings;
  }, [model.findings, query]);
  const priority = model.findings.find(item => item.severity === "critical" || item.severity === "warning" || item.scoreImpact < 0);
  const categoryFindings = useMemo(() => categoryLens === "all" ? matches : matches.filter(item => item.category === categoryLens), [matches, categoryLens]);
  const lensCounts = useMemo(() => countFindings(categoryFindings), [categoryFindings]);
  const categoryCounts = useMemo(() => {
    const scoped = severityLens === "all" ? matches : matches.filter((finding) => finding.severity === severityLens);
    return { all: scoped.length, ...Object.fromEntries(CATEGORIES.map((category) => [category, scoped.filter((finding) => finding.category === category).length])) } as Record<CategoryLens, number>;
  }, [matches, severityLens]);
  const visibleFindings = useMemo(() => severityLens === "all" ? categoryFindings : categoryFindings.filter((finding) => finding.severity === severityLens), [categoryFindings, severityLens]);
  const selectedFinding = model.findings.find((finding) => finding.id === selectedFindingId) ?? null;
  const selectedIndex = selectedFinding ? visibleFindings.findIndex((finding) => finding.id === selectedFinding.id) : -1;

  const dns = result.dns as Record<string, unknown>;
  const tls = result.tls as Record<string, unknown>;
  const http = result.http as Record<string, unknown>;
  const headers = headerRows(http);
  const headerPosture = useMemo(() => headers ? analyzeHeaders(headers) : null, [headers]);
  const httpsChain = Array.isArray(http.httpsChain) ? http.httpsChain.filter(isRecord) : [];
  const terminal = terminalHttpsResult(http);
  const tlsCollectorStatus = collectorMeta(tls).status;
  const httpCollectorStatus = collectorMeta(http).status;
  const dnsCollectorStatus = collectorMeta(dns).status;
  const tlsVerified = tls.authorized === true && tls.hostnameValid === true;
  const tlsStatus = tlsCollectorStatus === "failed" ? "Probe failed" : tls.error ? "Probe incomplete" : tls.legacyOnly === true ? "Obsolete TLS only" : tlsVerified ? "Verified certificate" : "Certificate problem";
  const httpTerminalStatus = statusForHttp(terminal?.status);
  const httpStatus = httpCollectorStatus === "ok"
    ? httpTerminalStatus
    : { label: httpCollectorStatus === "failed" ? "Probe failed" : "Partial evidence", tone: httpCollectorStatus === "failed" ? "red" as const : "muted" as const };
  const responses = [http.http, ...httpsChain].filter(isRecord).filter((hop) => finiteNumber(hop.status));
  const redirectCount = responses.filter((hop) => Number(hop.status) >= 300 && Number(hop.status) < 400).length;
  const categoryDescriptions: Record<Category, string> = {
    dns: dnsCollectorStatus === "failed" ? "Probe failed" : dnsCollectorStatus === "partial" ? "Partial evidence" : "Evidence complete",
    tls: tlsStatus,
    http: httpStatus.label,
  };
  const categoryAttention: Record<Category, boolean> = {
    dns: dnsCollectorStatus !== "ok",
    tls: tlsCollectorStatus !== "ok" || !tlsVerified,
    http: httpCollectorStatus !== "ok" || httpStatus.tone !== "green",
  };
  const failedReport = result.completeness.status === "failed";
  const partialReport = result.completeness.status === "partial";

  useEffect(() => {
    headingRef.current?.focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: "instant" });
  }, [result.host, result.inspectedAt]);

  useEffect(() => {
    if (inspectAnotherOpen) hostInputRef.current?.focus();
  }, [inspectAnotherOpen]);

  useEffect(() => {
    if (manualCopy) manualCopyRef.current?.focus();
  }, [manualCopy]);

  const announce = useCallback((message: string) => setStatusMessage(message), []);

  useEffect(() => {
    if (!statusMessage || isLoading) return;
    const timer = window.setTimeout(() => setStatusMessage(""), 3200);
    return () => clearTimeout(timer);
  }, [statusMessage, isLoading]);

  const switchTab = useCallback((next: Tab, focusTab = false) => {
    if (!window.matchMedia(INSPECTOR_DOCKED).matches) setSelectedFindingId(null);
    const updated = withViewTransition(() => {
      setTab(next);
      // Every tab opens with its own title; staying scrolled would hide it behind the bar.
      window.scrollTo({ top: 0, behavior: "instant" });
    });
    if (focusTab) void updated.then(() => document.getElementById(next + "-tab")?.focus());
    return updated;
  }, []);

  const openFinding = useCallback((finding: Finding, origin: HTMLElement | null, focusInspector: boolean) => {
    if (origin) originatingFindingRef.current = origin;
    setSelectedFindingId(finding.id);
    if (focusInspector || !window.matchMedia(INSPECTOR_DOCKED).matches) window.setTimeout(() => closeRef.current?.focus(), 0);
  }, []);

  const closeInspector = useCallback(() => {
    setSelectedFindingId(null);
    window.setTimeout(() => {
      if (manualCopyRef.current) { manualCopyRef.current.focus(); return; }
      const origin = originatingFindingRef.current;
      if (origin?.isConnected) origin.focus();
      else headingRef.current?.focus({ preventScroll: true });
    }, 0);
  }, []);

  /** J/K walk the visible list; the row takes focus so the list scrolls along. */
  const stepFinding = useCallback((direction: 1 | -1) => {
    if (!visibleFindings.length) return;
    const nextIndex = selectedIndex < 0
      ? (direction === 1 ? 0 : visibleFindings.length - 1)
      : (selectedIndex + direction + visibleFindings.length) % visibleFindings.length;
    const next = visibleFindings[nextIndex];
    setTab("overview");
    openFinding(next, null, false);
    window.setTimeout(() => {
      const row = document.getElementById("finding-row-" + next.id);
      if (row) originatingFindingRef.current = row;
      if (window.matchMedia(INSPECTOR_DOCKED).matches) row?.focus({ preventScroll: false });
    }, 0);
  }, [visibleFindings, selectedIndex, openFinding]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (event.key === "Escape" && selectedFindingId) {
        event.preventDefault();
        closeInspector();
        return;
      }
      if (!shortcuts || isTypingTarget(event.target)) return;
      if (event.key === "?") {
        event.preventDefault();
        document.getElementById("shortcuts-popover")?.togglePopover();
        return;
      }
      if (event.key === "j" || event.key === "J") stepFinding(1);
      else if (event.key === "k" || event.key === "K") stepFinding(-1);
      else if (/^[1-5]$/.test(event.key)) switchTab(tabs[Number(event.key) - 1], true);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [selectedFindingId, closeInspector, shortcuts, stepFinding, switchTab]);

  async function copyText(label: string, value: string): Promise<boolean> {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
        announce(label + " copied");
        return true;
      }
    } catch { /* Try the selection-based browser fallback below. */ }
    const field = document.createElement("textarea");
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    field.value = value;
    field.readOnly = true;
    field.style.position = "fixed";
    field.style.opacity = "0";
    document.body.appendChild(field);
    field.select();
    let copied = false;
    try { copied = document.execCommand("copy"); } catch { /* Manual copy remains available. */ }
    field.remove();
    previousFocus?.focus();
    if (copied) {
      announce(label + " copied");
    } else {
      setManualCopy({ label, value });
      announce(label + " ready to copy manually");
    }
    return copied;
  }
  /**
   * Shares a link that re-runs the inspection (or reopens the demo). Results are
   * never stored server-side, so the recipient sees a fresh, current report.
   */
  async function share() {
    const url = new URL(reportPath(isDemo ? { kind: "demo" } : { kind: "host", host: result.host }), window.location.origin).toString();
    const text = failedReport
      ? `CertScope inspection for ${result.host} · Score unavailable`
      : `CertScope posture report for ${result.host} · ${result.score.overall}/100${partialReport ? " (provisional)" : ""}`;
    try {
      if (navigator.share) {
        await navigator.share({ title: "CertScope — " + result.host, text, url });
        announce("Report link shared");
      } else await copyText("Report link", url);
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") announce("Share cancelled");
      else await copyText("Report link", url);
    }
  }
  function exportJson() {
    downloadText(result.host + "-certscope.json", JSON.stringify(result, null, 2), "application/json");
    announce("JSON export downloaded");
  }
  function exportMarkdown() {
    downloadText(result.host + "-certscope.md", inspectionToMarkdown(result), "text/markdown");
    announce("Markdown export downloaded");
  }
  function submitAnotherHost(event: FormEvent) {
    event.preventDefault();
    if (!nextHost.trim()) return;
    onInspectAnother(nextHost.trim());
  }
  function handleTabKey(event: React.KeyboardEvent<HTMLButtonElement>, index: number) {
    const direction = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (event.key === "Home" || event.key === "End") {
      event.preventDefault();
      switchTab(event.key === "Home" ? tabs[0] : tabs.at(-1)!, true);
      return;
    }
    if (!direction) return;
    event.preventDefault();
    switchTab(tabs[(index + direction + tabs.length) % tabs.length], true);
  }
  function viewEvidence(finding: Finding) {
    const target = evidenceTargetFor(finding);
    // A docked inspector stays open beside its evidence; an overlay gets out of the way.
    if (!window.matchMedia(INSPECTOR_DOCKED).matches) setSelectedFindingId(null);
    void switchTab(target.tab).then(() => {
      const element = document.getElementById(target.id);
      if (element instanceof HTMLDetailsElement) element.open = true;
      element?.scrollIntoView({ behavior: document.documentElement.dataset.motion === "off" || window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth", block: "center" });
      element?.focus({ preventScroll: true });
      setHighlightedEvidence(target.id);
      window.setTimeout(() => setHighlightedEvidence((current) => current === target.id ? null : current), 2_000);
    });
  }
  /** Lenses narrow the list; an open finding they hide closes, so the inspector never contradicts the list. */
  function applyLens(severity: FindingFilter, category: CategoryLens) {
    withViewTransition(() => {
      setSeverityLens(severity);
      setCategoryLens(category);
    });
    if (!selectedFindingId) return;
    const finding = model.findings.find((item) => item.id === selectedFindingId);
    const visible = finding && (severity === "all" || finding.severity === severity) && (category === "all" || finding.category === category);
    if (!visible) {
      setSelectedFindingId(null);
      announce("Inspector closed: the finding is outside the current lens");
    }
  }
  function openRaw() {
    switchTab("raw", true);
  }

  const rawJson = useMemo(() => JSON.stringify(result, null, 2), [result]);
  const inspectorOpen = selectedFinding !== null;
  function reveal(finding: Finding, origin: HTMLElement | null) {
    if (!visibleFindings.includes(finding)) {
      setQuery("");
      setSeverityLens("all");
      setCategoryLens("all");
    }
    openFinding(finding, origin, true);
  }
  return <>
    <section data-tab={tab} className={"report-workspace" + (inspectorOpen ? " inspector-open" : "") + (arriving ? " arriving" : "")} aria-label="Inspection report">
      <div className="report-main-header">
        <div className="command-bar">
          <ReportActions loading={isLoading} onReinspect={isDemo ? undefined : () => { setStatusMessage(""); onReinspect(result.host); }} onInspectAnother={() => setInspectAnotherOpen((open) => !open)} onShare={() => void share()} onExportJson={exportJson} onExportMarkdown={exportMarkdown} />
          <ShortcutsPopover enabled={shortcuts} />
        </div>
        <nav className="report-tabs-bar" aria-label="Report sections"><div role="tablist" aria-label="Report sections" className="report-tablist">{tabs.map((item, index) => <button type="button" role="tab" tabIndex={tab === item ? 0 : -1} aria-selected={tab === item} aria-controls={"panel-" + item} id={item + "-tab"} className={(tab === item ? "active" : "") + (item === "overview" || item === "raw" ? "" : " ink-" + item)} key={item} onClick={() => switchTab(item)} onKeyDown={(event) => handleTabKey(event, index)}>{item === "raw" ? "Raw" : item === "overview" ? "Overview" : item.toUpperCase()}{(item === "dns" || item === "tls" || item === "http") && <span className="tab-score" aria-hidden="true">{model.categories[item].observed ? model.categories[item].score : "—"}</span>}</button>)}</div></nav>
      </div>
      <div className="report-main">
        {inspectAnotherOpen && <form className="workspace-host-form" onSubmit={submitAnotherHost}>
          <label htmlFor="workspace-hostname">Another public hostname</label>
          <input ref={hostInputRef} id="workspace-hostname" value={nextHost} onChange={(event) => setNextHost(event.target.value)} placeholder="example.com" autoComplete="off" autoCapitalize="none" inputMode="url" spellCheck={false} />
          <button type="submit" className="primary-button" disabled={isLoading || !nextHost.trim()}>{isLoading ? "Inspecting…" : "Inspect"}</button>
        </form>}

        <div className="status-slot">
          {requestError && <div className="error-banner previous-report-banner" role="alert"><strong>Previous report remains displayed</strong><span>{requestError.message}</span><small>The {isDemo ? "deterministic demo" : "live"} report for {result.host} is still available while {requestError.requestedHost} could not be inspected.</small></div>}
          {result.completeness.issues.length > 0 && <p className={"completeness-note " + result.completeness.status}><strong>{failedReport ? "Inspection failed" : "Inspection incomplete"}</strong>{(showAllIssues ? result.completeness.issues : result.completeness.issues.slice(0, 3)).join("; ")}.{result.completeness.issues.length > 3 && <button type="button" className="inline-expand" onClick={() => setShowAllIssues((show) => !show)}>{showAllIssues ? "Show fewer issues" : `+${result.completeness.issues.length - 3} more`}</button>} {failedReport ? "No evidence was collected; re-inspect to try again." : "Remaining evidence is still valid."}</p>}
          {manualCopy && <div className="manual-copy-panel" role="region" aria-label={`Copy ${manualCopy.label} manually`}><div><strong>{manualCopy.label} ready to copy</strong><button type="button" className="text-button" onClick={() => setManualCopy(null)}>Close</button></div><p>Use Ctrl+C (or Copy on your device) to copy the selected text.</p><textarea ref={manualCopyRef} readOnly value={manualCopy.value} onFocus={(event) => event.currentTarget.select()} aria-label={`${manualCopy.label} text`} /></div>}
        </div>

        <ScoreRail tab={tab} linkedFindingId={linkedFindingId ?? selectedFindingId} result={result} model={model} isDemo={isDemo} headingRef={headingRef}>
          {tab === "overview" && !failedReport && <div className="report-priority">
            <div><strong>{priority ? "First priority" : partialReport ? "Review incomplete checks" : "No warnings or critical findings"}</strong>
              {priority && <p className={"ink-" + priority.category}>{priority.title}<span className="ink-tag">{priority.category.toUpperCase()}</span></p>}
              {priority?.remediation && <p className="priority-remedy">{priority.remediation}</p>}
            </div>
            {priority && <button className="primary-button" type="button" onClick={event => reveal(priority, event.currentTarget)}>Review action</button>}
          </div>}
        </ScoreRail>

        {tab === "overview" && <div id="panel-overview" role="tabpanel" aria-labelledby="overview-tab" className="overview-panel">
          {previous && <ReportChanges previous={previous} current={result} />}
          <ScoreLedger descriptions={categoryDescriptions} attention={categoryAttention} onOpenCategory={(category) => switchTab(category, true)} result={result} model={model} selectedFindingId={selectedFindingId} linkedFindingId={linkedFindingId} onLinkFinding={setLinkedFindingId} onSelectFinding={(id) => {
            const finding = model.findings.find((item) => item.id === id);
            if (!finding) return;
            reveal(finding, document.activeElement instanceof HTMLElement ? document.activeElement : null);
          }} />
          <FindingsPanel
            query={query}
            onSearch={value => { setQuery(value); setSelectedFindingId(null); }}
            total={result.findings.length}
            failed={failedReport}
            findings={visibleFindings}
            counts={lensCounts}
            severity={severityLens}
            category={categoryLens}
            categoryCounts={categoryCounts}
            selectedFindingId={selectedFindingId}
            linkedFindingId={linkedFindingId}
            onLinkFinding={setLinkedFindingId}
            onSeverity={(next) => applyLens(next, categoryLens)}
            onCategory={(next) => applyLens(severityLens, next)}
            onOpenFinding={(finding, origin) => openFinding(finding, origin, true)}
            onCopyChecklist={() => void copyText("Remediation checklist", remediationChecklist(result))}
            onOpenRaw={openRaw}
          />
          <SummaryCards dns={dns} tls={tls} http={http} tlsStatus={tlsStatus} httpStatus={httpStatus} redirectCount={redirectCount} responseCount={responses.length} headerPosture={headerPosture} onOpenTab={(next) => switchTab(next, true)} />
          <CollectionDetails result={result} model={model} />
        </div>}
        {tab === "dns" && <section id="panel-dns" role="tabpanel" aria-labelledby="dns-tab" className="evidence-panel ink-dns"><header className="section-heading"><h2>DNS evidence</h2><p className="section-aside">Structured record data and collector health.</p></header><CollectorFailure value={dns} category="dns" /><DnsEvidence dns={dns} highlightedEvidence={highlightedEvidence} onCopy={copyText} /></section>}
        {tab === "tls" && <section id="panel-tls" role="tabpanel" aria-labelledby="tls-tab" className="evidence-panel ink-tls"><header className="section-heading"><h2>TLS evidence</h2><p className="section-aside">Certificate identity, validity and validated connection attempts.</p></header><CollectorFailure value={tls} category="tls" /><TlsEvidence tls={tls} inspectedAt={result.inspectedAt} highlightedEvidence={highlightedEvidence} /></section>}
        {tab === "http" && <section id="panel-http" role="tabpanel" aria-labelledby="http-tab" className="evidence-panel ink-http"><header className="section-heading"><h2>HTTP evidence</h2><p className="section-aside">Redirect behavior, response semantics and parsed security headers.</p></header><CollectorFailure value={http} category="http" /><HttpEvidence http={http} highlightedEvidence={highlightedEvidence} /></section>}
        {tab === "raw" && <section id="panel-raw" role="tabpanel" aria-labelledby="raw-tab" className="evidence-panel"><header className="section-heading"><div><h2>Raw normalized report</h2><p className="section-aside">The complete JSON behind every view, export and score.</p></div><div className="raw-actions"><button type="button" className="ghost-button" onClick={() => void copyText("Raw JSON", JSON.stringify(result, null, 2))}>Copy JSON</button><button type="button" className="ghost-button" onClick={exportJson}>Download JSON</button><button type="button" className="ghost-button" aria-pressed={wrapRaw} onClick={() => setWrapRaw((wrap) => !wrap)}>{wrapRaw ? "Disable line wrap" : "Wrap lines"}</button></div></header><pre id="raw-evidence" tabIndex={0} role="region" aria-label="Report JSON" className={(wrapRaw ? "wrap " : "") + (highlightedEvidence === "raw-evidence" ? "evidence-highlight" : "")}><JsonText value={rawJson} /></pre></section>}
      </div>

      {inspectorOpen && <div className="inspector-scrim" aria-hidden="true" onClick={closeInspector} />}
      <FindingInspector
        result={result}
        finding={selectedFinding}
        position={selectedIndex >= 0 ? { index: selectedIndex + 1, total: visibleFindings.length } : null}
        onStep={stepFinding}
        onCopy={copyText}
        closeRef={closeRef}
        onClose={closeInspector}
        onViewEvidence={viewEvidence}
        onOpenRaw={openRaw}
      />
      <p className="action-status" role="status" aria-live="polite">{statusMessage}</p>
    </section>
  </>;
}
