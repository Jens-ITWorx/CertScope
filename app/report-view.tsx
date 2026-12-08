"use client";

import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import "./report-workspace.css";
import { inspectionToMarkdown } from "@/lib/inspect/report";
import { remediationChecklist } from "@/lib/inspect/report-insights";
import { reportPath } from "@/lib/inspect/report-location";
import { ReportChanges, ScoreBreakdown } from "./components/report/score-insights";
import { analyzeHeaders, type HeaderMap } from "@/lib/inspect/headers";
import { statusForHttp } from "@/lib/inspect/http-status";
import type { Finding, InspectionResult } from "@/lib/inspect/types";
import { ReportActions } from "./components/report/report-actions";
import { DiagnosticDrawer } from "./components/report/diagnostic-drawer";
import { FindingsPanel } from "./components/report/findings-panel";
import { SummaryCards } from "./components/report/summary-cards";
import { DnsEvidence, HttpEvidence, TlsEvidence } from "./components/report/evidence-views";
import {
  Gauge,
  type Tab,
  collectorMeta,
  downloadText,
  finiteNumber,
  formatInspectedAt,
  isRecord,
  tabs,
  terminalHttpsResult,
  toneForScore,
} from "./components/report/report-utils";

function headerRows(http: Record<string, unknown>) {
  const terminal = terminalHttpsResult(http);
  return terminal && isRecord(terminal.headers) ? terminal.headers as HeaderMap : null;
}

export function ReportView({ result, previous = null, source, isLoading = false, requestedHost, requestError, onReinspect, onInspectAnother }: {
  result: InspectionResult;
  /** The prior live report for this host in this tab, for a change summary. */
  previous?: InspectionResult | null;
  source: "demo" | "live";
  isLoading?: boolean;
  requestedHost: string | null;
  requestError: { requestedHost: string; message: string } | null;
  onReinspect: (host: string) => void;
  onInspectAnother: (host: string) => void;
}) {
  const isDemo = source === "demo";
  const [tab, setTab] = useState<Tab>("overview");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [showAllAddresses, setShowAllAddresses] = useState(false);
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
  const dialogRef = useRef<HTMLElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const originatingFindingRef = useRef<HTMLButtonElement | null>(null);
  const findings = useMemo(() => {
    const severityRank: Record<Finding["severity"], number> = { critical: 0, warning: 1, info: 2, good: 3 };
    return [...result.findings].sort((left, right) => severityRank[left.severity] - severityRank[right.severity] || left.scoreImpact - right.scoreImpact || left.id.localeCompare(right.id));
  }, [result.findings]);
  const selectedFinding = findings.find((finding) => finding.id === selectedFindingId) ?? null;
  const dns = result.dns as Record<string, unknown>;
  const tls = result.tls as Record<string, unknown>;
  const http = result.http as Record<string, unknown>;
  const headers = headerRows(http);
  const headerPosture = useMemo(() => headers ? analyzeHeaders(headers) : null, [headers]);
  const httpsChain = Array.isArray(http.httpsChain) ? http.httpsChain.filter(isRecord) : [];
  const terminal = terminalHttpsResult(http);
  const dnsCollectorStatus = collectorMeta(dns).status;
  const tlsCollectorStatus = collectorMeta(tls).status;
  const httpCollectorStatus = collectorMeta(http).status;
  const tlsVerified = tls.authorized === true && tls.hostnameValid === true;
  const tlsStatus = tlsCollectorStatus === "failed" ? "TLS probe failed" : tls.error ? "TLS probe incomplete" : tlsVerified ? "Verified certificate" : "Certificate needs attention";
  const httpTerminalStatus = statusForHttp(terminal?.status);
  const httpStatus = httpCollectorStatus === "ok"
    ? httpTerminalStatus
    : { label: httpCollectorStatus === "failed" ? "HTTP probe failed" : "HTTP evidence partial", tone: httpCollectorStatus === "failed" ? "red" as const : "muted" as const };
  const scoreTone = (category: "overall" | "dns" | "tls" | "http", value: number) => {
    const complete = category === "overall"
      ? result.completeness.status === "complete"
      : ({ dns: dnsCollectorStatus, tls: tlsCollectorStatus, http: httpCollectorStatus }[category] === "ok");
    return complete ? toneForScore(value) : "muted" as const;
  };
  const addresses = Array.isArray(dns.addresses) ? dns.addresses.map((address) => String(address)).filter(Boolean) : [];
  const responses = [http.http, ...httpsChain].filter(isRecord).filter((hop) => finiteNumber(hop.status));
  const redirectCount = responses.filter((hop) => Number(hop.status) >= 300 && Number(hop.status) < 400).length;
  const categoryDescriptions = {
    dns: dnsCollectorStatus === "failed" ? "DNS probe failed" : dnsCollectorStatus === "partial" ? "DNS evidence partial" : "DNS evidence complete",
    tls: tlsStatus,
    http: httpStatus.label,
  };
  const overallTone = scoreTone("overall", result.score.overall);
  const failedReport = result.completeness.status === "failed";
  const partialReport = result.completeness.status === "partial";
  const coverageLabel = result.completeness.status === "complete" ? "Complete inspection" : result.completeness.status === "partial" ? "Partial inspection" : "Inspection incomplete";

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

  useEffect(() => {
    if (!selectedFinding) return;
    const previousOverflow = document.body.style.overflow;
    const backgroundElements = [...document.querySelectorAll<HTMLElement>(".app-topbar, .cert-main > *:not(.drawer-backdrop)")];
    const previousInert = backgroundElements.map((element) => element.hasAttribute("inert"));
    backgroundElements.forEach((element) => element.setAttribute("inert", ""));
    document.body.style.overflow = "hidden";
    const focusTarget = window.setTimeout(() => closeRef.current?.focus(), 0);
    const dialog = dialogRef.current;
    const closeOnKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setSelectedFindingId(null);
        return;
      }
      if (event.key !== "Tab" || !dialog) return;
      const focusable = [...dialog.querySelectorAll<HTMLElement>("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])")].filter((element) => !element.hasAttribute("disabled"));
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    dialog?.addEventListener("keydown", closeOnKey);
    return () => {
      window.clearTimeout(focusTarget);
      dialog?.removeEventListener("keydown", closeOnKey);
      backgroundElements.forEach((element, index) => {
        if (!previousInert[index]) element.removeAttribute("inert");
      });
      document.body.style.overflow = previousOverflow;
      if (originatingFindingRef.current?.isConnected) originatingFindingRef.current.focus();
      else document.getElementById("raw-tab")?.focus();
    };
  }, [selectedFinding]);

  function announce(message: string) {
    setStatusMessage(message);
  }
  async function copyText(label: string, value: string) {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
        announce(label + " copied");
        return;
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
  function switchTab(next: Tab) {
    setTab(next);
  }
  function openEvidenceTab(next: Tab) {
    switchTab(next);
    document.getElementById(next + "-tab")?.focus();
  }
  function submitAnotherHost(event: FormEvent) {
    event.preventDefault();
    if (!nextHost.trim()) return;
    onInspectAnother(nextHost.trim());
  }
  function handleTabKey(event: React.KeyboardEvent<HTMLButtonElement>, index: number) {
    const direction = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (event.key === "Home") {
      event.preventDefault();
      switchTab(tabs[0]);
      document.getElementById(tabs[0] + "-tab")?.focus();
      return;
    }
    if (event.key === "End") {
      event.preventDefault();
      const last = tabs.at(-1)!;
      switchTab(last);
      document.getElementById(last + "-tab")?.focus();
      return;
    }
    if (!direction) return;
    event.preventDefault();
    const nextIndex = (index + direction + tabs.length) % tabs.length;
    switchTab(tabs[nextIndex]);
    document.getElementById(tabs[nextIndex] + "-tab")?.focus();
  }
  function evidenceTargetFor(finding: Finding) {
    const pointer = finding.evidence.join(" ");
    if (pointer.includes("._meta")) return { tab: finding.category, id: finding.category + "-collector" };
    if (/tls\.(endpoints|attempts|invalidEndpoints|certificatesIdentical|refused)/.test(pointer)) return { tab: "tls" as const, id: "tls-attempts" };
    if (pointer.includes("tls.")) return { tab: "tls" as const, id: "tls-certificate" };
    if (/dns\.(dmarc|spf|mtaSts|tlsRpt|caa|dnssec)/.test(pointer)) return { tab: "dns" as const, id: "dns-mail-posture" };
    if (pointer.includes("dns.")) return { tab: "dns" as const, id: "dns-records" };
    if (pointer.includes(".cookies")) return { tab: "http" as const, id: "http-cookie-evidence" };
    if (/\.headers\.(server|x-powered-by)/.test(pointer)) return { tab: "http" as const, id: "http-normalized-headers" };
    if (pointer.includes("headers") || pointer.includes("header")) return { tab: "http" as const, id: "http-header-posture" };
    if (pointer.includes("httpsChain") || pointer.includes("http.http")) return { tab: "http" as const, id: "http-redirect-chain" };
    return { tab: "raw" as const, id: "raw-evidence" };
  }
  function viewEvidence(finding: Finding) {
    const target = evidenceTargetFor(finding);
    setSelectedFindingId(null);
    switchTab(target.tab);
    window.setTimeout(() => {
      const element = document.getElementById(target.id);
      if (element instanceof HTMLDetailsElement) element.open = true;
      element?.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth", block: "center" });
      element?.focus();
      setHighlightedEvidence(target.id);
      window.setTimeout(() => setHighlightedEvidence((current) => current === target.id ? null : current), 2_000);
    }, 0);
  }


  return <>
    <section className="report-workspace" aria-label="Inspection report">
      <h1 className="sr-only">CertScope inspection report for {result.host}</h1>
      <header className="report-context-bar">
        <div className="report-identity"><p>{isDemo ? "Deterministic demo report" : "Live inspection report"}</p><h2 ref={headingRef} tabIndex={-1}>{result.host}</h2></div>
        <dl className="report-context-meta">
          <div>
            <dt>Coverage</dt>
            <dd><span className={"status-badge " + result.completeness.status}>{coverageLabel}</span><span className="coverage-count">{result.completeness.complete}/{result.completeness.total} collectors</span></dd>
          </div>
          <div>
            <dt>Addresses</dt>
            <dd className="address-list">{addresses.length ? <>
              {(showAllAddresses ? addresses : addresses.slice(0, 4)).join(" · ")}
              {addresses.length > 4 && <button type="button" className="inline-expand" onClick={() => setShowAllAddresses((show) => !show)}>{showAllAddresses ? "Show fewer addresses" : `+${addresses.length - 4} more`}</button>}
            </> : "Unavailable"}</dd>
          </div>
          <div><dt>Last inspected</dt><dd title={result.inspectedAt}>{formatInspectedAt(result.inspectedAt)}</dd></div>
          {result.timings && <div>
            <dt>Collection time</dt>
            <dd title={`DNS ${result.timings.dnsMs} ms, then TLS ${result.timings.tlsMs} ms and HTTP ${result.timings.httpMs} ms in parallel`}>{(result.timings.totalMs / 1_000).toFixed(1)} s</dd>
          </div>}
        </dl>
        {inspectAnotherOpen && <form className="workspace-host-form" onSubmit={submitAnotherHost}>
          <label htmlFor="workspace-hostname">Another public hostname</label>
          <input ref={hostInputRef} id="workspace-hostname" value={nextHost} onChange={(event) => setNextHost(event.target.value)} placeholder="example.com" autoComplete="off" autoCapitalize="none" inputMode="url" spellCheck={false} />
          <button type="submit" disabled={isLoading || !nextHost.trim()}>{isLoading ? "Inspecting…" : "Inspect"}</button>
        </form>}
      </header>
      <div className="score-row">
        <div className={"metric-card overall " + overallTone}><div><span>{partialReport ? "Provisional posture" : "Overall posture"}</span><strong>{failedReport ? "—" : <>{result.score.overall}<small>/ 100</small></>}</strong><em>{result.score.cap
            ? `Capped at ${result.score.cap.limit} by ${result.score.cap.findingId} (category average ${result.score.uncapped ?? result.score.overall})`
            : result.completeness.status === "complete" ? `(DNS ${result.score.categories.dns} + TLS ${result.score.categories.tls} + HTTP ${result.score.categories.http}) ÷ 3 = ${result.score.overall} (rounded)` : failedReport ? "Score unavailable because the collectors failed" : "Based on incomplete evidence"}</em></div>{!failedReport && <Gauge value={result.score.overall} tone={overallTone} />}</div>
        <div className="category-score-grid">
          {(["dns", "tls", "http"] as const).map((category) => {
            const value = result.score.categories[category];
            const label = category.toUpperCase();
            const observed = result.completeness.collectors[category] !== "failed";
            return <button type="button" key={category} className={`metric-card ${category} ${scoreTone(category, value)}`} onClick={() => openEvidenceTab(category)} aria-label={`View ${label} evidence, ${observed ? `score ${value} out of 100` : "score unavailable"}. ${categoryDescriptions[category]}`}>
              <span className="metric-caption">{label}<span aria-hidden="true">↗</span></span>
              <strong>{observed ? <>{value}<small>/100</small></> : "—"}</strong>
              {observed && <meter aria-hidden="true" min={0} max={100} value={value} />}
              <em>{categoryDescriptions[category]}</em>
            </button>;
          })}
        </div>
      </div>

      {isLoading && requestedHost && <div className="report-status-row" role="status">{requestedHost === result.host ? "Re-inspecting" : "Inspecting"} {requestedHost}…</div>}
      {requestError && <div className="error-banner previous-report-banner" role="alert"><strong>Previous report remains displayed</strong><span>{requestError.message}</span><small>The {isDemo ? "deterministic demo" : "live"} report for {result.host} is still available while {requestError.requestedHost} could not be inspected.</small></div>}
      {result.completeness.issues.length > 0 && <p className={"completeness-note " + result.completeness.status}><strong>Inspection incomplete</strong>{(showAllIssues ? result.completeness.issues : result.completeness.issues.slice(0, 3)).join(" · ")}{result.completeness.issues.length > 3 && <button type="button" className="inline-expand" onClick={() => setShowAllIssues((show) => !show)}>{showAllIssues ? "Show fewer issues" : `+${result.completeness.issues.length - 3} more`}</button>} Remaining evidence is still valid.</p>}

      <div className="report-tabs-bar"><nav aria-label="Report sections"><div role="tablist" aria-label="Report sections" className="report-tablist">{tabs.map((item, index) => <button type="button" role="tab" tabIndex={tab === item ? 0 : -1} aria-selected={tab === item} aria-controls={"panel-" + item} id={item + "-tab"} className={tab === item ? "active" : ""} key={item} onClick={() => switchTab(item)} onKeyDown={(event) => handleTabKey(event, index)}>{item === "raw" ? "Raw" : item.toUpperCase()}</button>)}</div></nav><ReportActions loading={isLoading} onReinspect={isDemo ? undefined : () => { announce("Re-inspection started"); onReinspect(result.host); }} onInspectAnother={() => setInspectAnotherOpen((open) => !open)} onShare={() => void share()} onExportJson={exportJson} onExportMarkdown={exportMarkdown} /></div>
      <p className="action-status" role="status" aria-live="polite">{statusMessage}</p>
      {manualCopy && <div className="manual-copy-panel" role="region" aria-label={`Copy ${manualCopy.label} manually`}><div><strong>{manualCopy.label} ready to copy</strong><button type="button" onClick={() => setManualCopy(null)}>Close</button></div><p>Use Ctrl+C (or Copy on your device) to copy the selected text.</p><textarea ref={manualCopyRef} readOnly value={manualCopy.value} onFocus={(event) => event.currentTarget.select()} aria-label={`${manualCopy.label} text`} /></div>}

      {tab === "overview" && <div id="panel-overview" role="tabpanel" aria-labelledby="overview-tab">
        {previous && <ReportChanges previous={previous} current={result} />}
        {!failedReport && <ScoreBreakdown result={result} />}
        <FindingsPanel findings={findings} onOpenFinding={(finding, origin) => { originatingFindingRef.current = origin; setSelectedFindingId(finding.id); }} onCopyChecklist={() => void copyText("Remediation checklist", remediationChecklist(result))} onOpenRaw={() => openEvidenceTab("raw")} />
        <SummaryCards dns={dns} tls={tls} http={http} tlsVerified={tlsVerified} tlsStatus={tlsStatus} httpStatus={httpStatus} redirectCount={redirectCount} responseCount={responses.length} headerPosture={headerPosture} onOpenTab={openEvidenceTab} />
      </div>}
      {tab === "dns" && <section id="panel-dns" role="tabpanel" aria-labelledby="dns-tab" className="single-detail"><header><div><h2>DNS evidence</h2><p>Structured record data and collector health.</p></div></header><DnsEvidence dns={dns} highlightedEvidence={highlightedEvidence} onCopy={copyText} /></section>}
      {tab === "tls" && <section id="panel-tls" role="tabpanel" aria-labelledby="tls-tab" className="single-detail"><header><div><h2>TLS evidence</h2><p>Certificate identity, validity and validated connection attempts.</p></div></header><TlsEvidence tls={tls} highlightedEvidence={highlightedEvidence} /></section>}
      {tab === "http" && <section id="panel-http" role="tabpanel" aria-labelledby="http-tab" className="single-detail"><header><div><h2>HTTP evidence</h2><p>Redirect behavior, response semantics and parsed security headers.</p></div></header><HttpEvidence http={http} highlightedEvidence={highlightedEvidence} /></section>}
      {tab === "raw" && <section id="panel-raw" role="tabpanel" aria-labelledby="raw-tab" className="single-detail"><header><div><h2>Raw normalized report</h2><p>Complete JSON representation used by the diagnostics and exports.</p></div><div className="raw-actions"><button type="button" onClick={() => void copyText("Raw JSON", JSON.stringify(result, null, 2))}>Copy JSON</button><button type="button" onClick={exportJson}>Download JSON</button><button type="button" aria-pressed={wrapRaw} onClick={() => setWrapRaw((wrap) => !wrap)}>{wrapRaw ? "Disable line wrap" : "Wrap lines"}</button></div></header><pre id="raw-evidence" tabIndex={-1} className={(wrapRaw ? "wrap " : "") + (highlightedEvidence === "raw-evidence" ? "evidence-highlight" : "")}>{JSON.stringify(result, null, 2)}</pre></section>}
    </section>

    {selectedFinding && <DiagnosticDrawer finding={selectedFinding} dialogRef={dialogRef} closeRef={closeRef} onClose={() => setSelectedFindingId(null)} onViewEvidence={viewEvidence} onOpenRaw={() => { switchTab("raw"); setSelectedFindingId(null); }} />}
  </>;
}
