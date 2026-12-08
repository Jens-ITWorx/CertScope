"use client";

import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { ReportView } from "./report-view";
import { InspectionProgress } from "./components/inspection-progress";
import { demoInspection } from "@/lib/inspect/demo";
import { isInspectionResult } from "@/lib/inspect/validation";
import { hostFromUserInput } from "@/lib/inspect/host-input";
import { readReportLocation, reportPath, type ReportLocation } from "@/lib/inspect/report-location";
import type { InspectionResult } from "@/lib/inspect/types";
import { CERTSCOPE_VERSION } from "@/lib/version";
import "./landing.css";

type ReportSource = "demo" | "live";
/** `previous` is the prior live report for the same host, kept only in memory for comparison. */
type ActiveReport = { result: InspectionResult; source: ReportSource; previous: InspectionResult | null };
type RequestState =
  | { status: "idle" | "success" }
  | { status: "loading"; requestedHost: string; startedAt: number }
  | { status: "error"; requestedHost: string; message: string };
type Navigation = "push" | "replace" | "none";

function ShieldLogo() {
  return <svg viewBox="0 0 32 36" aria-hidden="true"><path d="M16 1.5 29 6v10.2c0 8.2-5.3 14.7-13 18.3C8.3 30.9 3 24.4 3 16.2V6L16 1.5Z" fill="currentColor" opacity=".95"/><path d="m10.3 17.6 3.6 3.7 7.8-9" fill="none" stroke="#06111f" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"/></svg>;
}
function SearchIcon() {
  return <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5" fill="none" stroke="currentColor" strokeWidth="2"/><path d="m16 16 4 4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/></svg>;
}
function CheckIcon() {
  return <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12.5 4.2 4.2L19.5 6.5" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round"/></svg>;
}
function ArrowIcon() {
  return <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h13m-5-5 5 5-5 5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/></svg>;
}

const capabilities = [
  { label: "DNS", title: "Name resolution", detail: "Review address records, mail routing, SPF and DMARC policy.", icon: <path d="M4 16h5v5H4zM15 16h5v5h-5zM9.5 3h5v5h-5zM12 8v4m-5.5 4v-4h11v4" /> },
  { label: "TLS", title: "Certificate trust", detail: "Check the certificate chain, hostname match, expiry and negotiated protocol.", icon: <><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/></> },
  { label: "HTTP", title: "Web response", detail: "Follow redirects and inspect the final response for browser security headers.", icon: <><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M2 9h20m-16 5 2 2-2 2m4-2h5"/></> },
];
const securityBoundaries = ["Public hosts only", "Ports 80 / 443", "Redirects revalidated", "Bounded deadlines", "No scan history"];
const unavailableMessage = "Inspection service is temporarily unavailable. Try again shortly.";

export default function Home() {
  const [host, setHost] = useState("");
  const [report, setReport] = useState<ActiveReport | null>(null);
  const [request, setRequest] = useState<RequestState>({ status: "idle" });
  const loading = request.status === "loading";
  const abortRef = useRef<AbortController | null>(null);
  const reportRef = useRef<ActiveReport | null>(null);
  /** Results seen in this tab, so back/forward never re-probes a host. */
  const cacheRef = useRef(new Map<string, InspectionResult>());
  useEffect(() => { reportRef.current = report; }, [report]);

  const navigate = useCallback((location: ReportLocation, mode: Navigation) => {
    if (mode === "none") return;
    const path = reportPath(location);
    if (window.location.pathname + window.location.search === path) return;
    if (mode === "push") window.history.pushState(null, "", path);
    else window.history.replaceState(null, "", path);
  }, []);

  const runInspection = useCallback(async (rawHost: string, mode: Navigation = "push") => {
    const requestedHost = hostFromUserInput(rawHost);
    if (!requestedHost) return;
    setHost(requestedHost);
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setRequest({ status: "loading", requestedHost, startedAt: Date.now() });
    try {
      const response = await fetch(`/api/inspect?host=${encodeURIComponent(requestedHost)}`, { cache: "no-store", signal: controller.signal });
      const body = await response.json().catch(() => null) as unknown;
      if (controller.signal.aborted) return;
      if (!response.ok) {
        const message = typeof body === "object" && body !== null && "error" in body && typeof body.error === "string"
          ? body.error
          : unavailableMessage;
        throw new Error(message);
      }
      if (!isInspectionResult(body)) throw new Error("Inspection returned an invalid response");
      const current = reportRef.current;
      const previous = current?.source === "live" && current.result.host === body.host ? current.result : null;
      cacheRef.current.set(body.host, body);
      setReport({ result: body, source: "live", previous });
      setHost(body.host);
      setRequest({ status: "success" });
      navigate({ kind: "host", host: body.host }, previous ? "replace" : mode);
    } catch (error) {
      if (controller.signal.aborted) return;
      const message = error instanceof Error ? error.message : unavailableMessage;
      setRequest({ status: "error", requestedHost, message });
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
    }
  }, [navigate]);

  function cancelInspection() {
    abortRef.current?.abort();
    abortRef.current = null;
    setRequest({ status: "idle" });
  }

  function inspect(event: FormEvent) {
    event.preventDefault();
    void runInspection(host);
  }

  const loadDemo = useCallback((mode: Navigation = "push") => {
    abortRef.current?.abort();
    setReport({ result: demoInspection, source: "demo", previous: null });
    setRequest({ status: "idle" });
    navigate({ kind: "demo" }, mode);
  }, [navigate]);

  // Open the report named in the address bar, and follow back/forward.
  useEffect(() => {
    const show = () => {
      const location = readReportLocation(window.location.search);
      if (location.kind === "demo") return loadDemo("none");
      if (location.kind === "none") {
        abortRef.current?.abort();
        setReport(null);
        setRequest({ status: "idle" });
        return;
      }
      const cached = cacheRef.current.get(location.host);
      if (cached) {
        abortRef.current?.abort();
        setReport({ result: cached, source: "live", previous: null });
        setHost(location.host);
        setRequest({ status: "success" });
        return;
      }
      void runInspection(location.host, "replace");
    };
    show();
    window.addEventListener("popstate", show);
    return () => {
      window.removeEventListener("popstate", show);
      abortRef.current?.abort();
    };
  }, [loadDemo, runInspection]);

  const demoWarning = demoInspection.findings.find((finding) => finding.severity === "warning") ?? demoInspection.findings[0];
  const landingError = request.status === "error" ? request.message : "";

  return <div className="cert-app-shell">
    <header className="app-topbar">
      <Link href="/" prefetch={false} className="brand-lockup inspector-brand" aria-label="CertScope home" onClick={(event) => {
        if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        cancelInspection();
        setReport(null);
        setHost("");
        navigate({ kind: "none" }, "push");
        requestAnimationFrame(() => {
          window.scrollTo(0, 0);
          document.getElementById("hostname")?.focus({ preventScroll: true });
        });
      }}><span className="brand-mark"><ShieldLogo /></span>{report
        ? <span className="inspector-wordmark">CertScope</span>
        : <h1 className="inspector-wordmark">CertScope</h1>}</Link>
      <div className="product-context inspector-context">Domain posture inspector</div>
      <div className="topbar-right"><span className="version-chip">v{CERTSCOPE_VERSION}</span><a className="repo-link" href="https://gitea.itworx.tech/Jens/CertScope-Public" target="_blank" rel="noreferrer">Public source</a></div>
    </header>

    <main className="cert-main">
      {report && request.status === "loading" && <InspectionProgress key={request.startedAt} host={request.requestedHost} startedAt={request.startedAt} onCancel={cancelInspection} compact />}
      {report ? <ReportView key={report.result.host + report.result.inspectedAt + report.source}
        result={report.result}
        previous={report.previous}
        source={report.source}
        isLoading={loading}
        requestedHost={request.status === "loading" ? request.requestedHost : null}
        requestError={request.status === "error" ? request : null}
        onReinspect={(currentHost) => void runInspection(currentHost, "replace")}
        onInspectAnother={(nextHost) => void runInspection(nextHost)}
      /> : <div className="inspector-landing">
        <section className="inspection-desk" aria-labelledby="certscope-title">
          <div className="inspection-intro">
            <h2 id="certscope-title" className="inspection-purpose">Inspect a domain’s public posture.</h2>
            <p className="inspection-description">Trace every score deduction to the DNS record, certificate or HTTP response behind it.</p>
            <form onSubmit={inspect} className="inspection-form" aria-label="Inspect a hostname">
              <label htmlFor="hostname">Public hostname</label>
              <div className="inspection-input-row">
                <input id="hostname" value={host} onChange={(event) => setHost(event.target.value)} placeholder="example.com" autoComplete="off" autoCapitalize="none" spellCheck={false} inputMode="url" aria-describedby="hostname-help" />
                <button type="submit" disabled={loading || !host.trim()}><SearchIcon />{loading ? "Inspecting…" : "Inspect"}</button>
              </div>
              <p id="hostname-help">You can also paste a URL. Only its hostname is inspected.</p>
              <div className="inspection-examples" aria-label="Example hostnames"><span>Try</span>{["example.com", "github.com", "cloudflare.com"].map((example) => <button type="button" key={example} disabled={loading} onClick={() => {
                setHost(example);
                document.getElementById("hostname")?.focus();
              }} aria-label={"Use " + example}>{example}</button>)}</div>
              {landingError && <div className="error-banner" role="alert"><strong>Inspection unavailable</strong><span>{landingError}</span></div>}
            </form>
            {request.status === "loading" && <InspectionProgress key={request.startedAt} host={request.requestedHost} startedAt={request.startedAt} onCancel={cancelInspection} compact />}
          </div>
          <section className="sample-console" aria-labelledby="sample-title">
            <header className="sample-header"><h2 id="sample-title">Demo report</h2><span>Offline fixture</span></header>
            <div className="sample-body">
              <p className="sample-host">{demoInspection.host}</p>
              <div className="sample-readout">
                <div className="sample-score"><span>Overall score</span><strong>{demoInspection.score.overall}</strong><small>out of 100</small></div>
                <dl className="sample-categories">
                  {(["dns", "tls", "http"] as const).map((category) => <div key={category}>
                    <dt>{category.toUpperCase()}</dt>
                    <dd><span>{demoInspection.score.categories[category]}</span><meter aria-hidden="true" min="0" max="100" value={demoInspection.score.categories[category]}/></dd>
                  </div>)}
                </dl>
              </div>
              <div className="sample-finding"><span aria-hidden="true">!</span><div><strong>{demoWarning.title}</strong><p>{demoWarning.summary}</p></div></div>
            </div>
            <button type="button" className="sample-open" onClick={() => loadDemo()} disabled={loading}>Load demo <ArrowIcon /></button>
          </section>
        </section>
        <section className="inspection-scope" aria-labelledby="capabilities-title">
          <h2 id="capabilities-title">What gets checked</h2>
          <div className="scope-grid">{capabilities.map((capability) => <article className="scope-card" key={capability.label}>
            <div className="scope-protocol"><svg viewBox="0 0 24 24" aria-hidden="true">{capability.icon}</svg>{capability.label}</div>
            <h3>{capability.title}</h3><p>{capability.detail}</p>
          </article>)}</div>
        </section>
        <section className="inspection-boundary" aria-label="Inspection security boundary">
          <h2>Inspection safeguards</h2><ul>{securityBoundaries.map((boundary) => <li key={boundary}><CheckIcon />{boundary}</li>)}</ul>
        </section>
      </div>}
    </main>
  </div>;
}
