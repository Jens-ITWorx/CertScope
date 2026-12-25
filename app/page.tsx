"use client";

import { FormEvent, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import dynamic from "next/dynamic";
import { InspectionProgress } from "./components/inspection-progress";
import { Seal, SealMark } from "./components/seal";
import { isTypingTarget, usePreferences } from "./components/preferences";
import { demoInspection } from "@/lib/inspect/demo";
import { isInspectionResult } from "@/lib/inspect/validation";
import { hostFromUserInput } from "@/lib/inspect/host-input";
import { buildReportModel } from "@/lib/inspect/report-model";
import { readReportLocation, reportPath, type ReportLocation } from "@/lib/inspect/report-location";
import type { InspectionResult } from "@/lib/inspect/types";
import { CERTSCOPE_VERSION } from "@/lib/version";
import "./landing.css";

const ReportView = dynamic(() => import("./report-view").then(module => module.ReportView), {
  loading: () => <p role="status" className="inspection-progress">Opening report…</p>,
});

type ReportSource = "demo" | "live";
/** `previous` is the prior live report for the same host, kept only in memory for comparison. */
type ActiveReport = { result: InspectionResult; source: ReportSource; previous: InspectionResult | null };
type RequestState =
  | { status: "idle" | "success" }
  | { status: "loading"; requestedHost: string; startedAt: number }
  | { status: "error"; requestedHost: string; message: string };
type Navigation = "push" | "replace" | "none";

const unavailableMessage = "Inspection service is temporarily unavailable. Try again shortly.";
const demoModel = buildReportModel(demoInspection);

export default function Home() {
  const [host, setHost] = useState("");
  const [hostMissing, setHostMissing] = useState(false);
  const [report, setReport] = useState<ActiveReport | null>(null);
  const [request, setRequest] = useState<RequestState>({ status: "idle" });
  const loading = request.status === "loading";
  const abortRef = useRef<AbortController | null>(null);
  const reportRef = useRef<ActiveReport | null>(null);
  /** Keep the most recent 20 hosts and their comparisons for history navigation. */
  const cacheRef = useRef(new Map<string, ActiveReport>());
  const { preferences, toggleMotion, togglePresentation, toggleShortcuts } = usePreferences();
  const posture = useMemo(() => report ? buildReportModel(report.result).posture : "idle", [report]);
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
      const next: ActiveReport = { result: body, source: "live", previous };
      const cache = cacheRef.current;
      cache.delete(body.host);
      cache.set(body.host, next);
      if (cache.size > 20) cache.delete(cache.keys().next().value!);
      setReport(next);
      setHost(body.host);
      setRequest({ status: "success" });
      navigate({ kind: "host", host: body.host }, previous ? "replace" : mode);
    } catch (error) {
      if (controller.signal.aborted) return;
      // fetch() rejects with a TypeError when the service cannot be reached at all.
      const message = error instanceof TypeError ? "Could not reach the inspection service. Check the connection and try again." : error instanceof Error ? error.message : unavailableMessage;
      setRequest({ status: "error", requestedHost, message });
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
    }
  }, [navigate]);

  function cancelInspection() {
    if (!report) navigate({ kind: "none" }, "replace");
    abortRef.current?.abort();
    abortRef.current = null;
    setRequest({ status: "idle" });
  }

  function inspect(event: FormEvent) {
    event.preventDefault();
    if (!hostFromUserInput(host)) {
      setHostMissing(true);
      document.getElementById("hostname")?.focus();
      return;
    }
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
        setReport(cached);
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

  // Global shortcuts: M motion, P presentation, / focuses the hostname field.
  useEffect(() => {
    if (!preferences.shortcuts) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (document.querySelector('.finding-inspector[aria-modal="true"]') || event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey || isTypingTarget(event.target)) return;
      if (event.key === "m" || event.key === "M") toggleMotion();
      else if (event.key === "p" || event.key === "P") togglePresentation();
      else if (event.key === "/") {
        const field = document.getElementById("hostname") ?? document.getElementById("workspace-hostname");
        if (field) {
          event.preventDefault();
          field.focus();
        } else {
          const opener = document.querySelector<HTMLButtonElement>(".report-actions .inspect-another-btn");
          if (opener && opener.offsetParent) {
            event.preventDefault();
            opener.click();
          }
        }
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [preferences.shortcuts, toggleMotion, togglePresentation]);

  const demoWarning = demoModel.findings.find((finding) => finding.severity === "warning") ?? demoModel.findings[0];
  // The hero seal follows the field: a name shows its own blank weave before anything is known about it.
  const sealHost = useDeferredValue(request.status === "loading" ? request.requestedHost : hostFromUserInput(host).toLowerCase());
  const landingError = request.status === "error" ? request.message : "";

  return <div className="cert-app-shell" data-posture={posture} data-activity={loading ? "inspecting" : "idle"} data-view={report ? "report" : "landing"}>
    <header className="app-topbar">
      <Link href="/" prefetch={false} className="brand-lockup" aria-label="CertScope home" onClick={(event) => {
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
      }}><span className="brand-mark"><SealMark /></span>{report
        ? <span className="brand-wordmark">CertScope</span>
        : <h1 className="brand-wordmark">CertScope</h1>}</Link>
    </header>

    <main className="cert-main">
      {report && request.status === "loading" && <InspectionProgress key={request.startedAt} host={request.requestedHost} startedAt={request.startedAt} onCancel={cancelInspection} compact />}
      {report && <h1 className="sr-only">CertScope inspection report for {report.result.host}</h1>}
      {report ? <ReportView key={report.result.host + report.result.inspectedAt + report.source}
        result={report.result}
        previous={report.previous}
        source={report.source}
        shortcuts={preferences.shortcuts}
        isLoading={loading}
        requestError={request.status === "error" ? request : null}
        onReinspect={(currentHost) => void runInspection(currentHost, "replace")}
        onInspectAnother={(nextHost) => void runInspection(nextHost)}
      /> : <div className="inspector-landing">
        <form onSubmit={inspect} className="inspection-form" aria-labelledby="certscope-title">
          <h2 id="certscope-title" className="landing-title">See where a domain&rsquo;s security holds, and where it breaks.</h2>
          <label htmlFor="hostname">Public hostname</label>
          <input id="hostname" style={{ "--len": Math.max(11, host.length) } as React.CSSProperties} value={host} onChange={(event) => { setHost(event.target.value); setHostMissing(false); }} placeholder="example.com" autoComplete="off" autoCapitalize="none" spellCheck={false} inputMode="url" aria-describedby="hostname-help" aria-invalid={hostMissing || undefined} />
          <div className="inspection-go">
            <button type="submit" className="primary-button" disabled={loading}>{loading ? "Inspecting…" : "Inspect"}</button>
            {!loading && <p className="inspection-examples">or try {["example.com", "github.com", "cloudflare.com"].map((example, index) => <span key={example}>{index > 0 && ", "}<button type="button" onClick={() => {
              setHost(example);
              setHostMissing(false);
              document.getElementById("hostname")?.focus();
            }} aria-label={"Use " + example}>{example}</button></span>)}</p>}
          </div>
          <p id="hostname-help" role={hostMissing ? "alert" : undefined} className={hostMissing ? "missing" : undefined}>{hostMissing ? "Enter a hostname first, such as example.com." : "DNS, certificate and HTTP checks in one report. A pasted URL is reduced to its hostname."}</p>
          {landingError && <div className="error-banner" role="alert"><strong>Inspection unavailable</strong><span>{landingError}</span></div>}
        </form>
        {request.status === "loading" && <InspectionProgress key={request.startedAt} host={request.requestedHost} startedAt={request.startedAt} onCancel={cancelInspection} />}
        <section className="hero-seal" aria-labelledby="sample-title">
          {sealHost
            ? <Seal legend host={sealHost} model={null} working={loading}><span className="seal-state">{loading ? "Inspecting" : "Not inspected"}</span></Seal>
            : <Seal legend host={demoInspection.host} model={demoModel}><strong className="seal-score">{demoModel.overall.value}</strong></Seal>}
          {!loading && <div className="seal-caption">
            <h2 id="sample-title">{sealHost ? `The seal of ${sealHost}` : "The seal of the demo report"}</h2>
            <p>{sealHost
              ? "Every name has its own weave. An inspection shows which parts of it hold."
              : `${demoWarning.title}, so the ${demoWarning.category.toUpperCase()} ring is open by ${Math.abs(demoWarning.scoreImpact)} points.`}</p>
            <button type="button" className="text-button" onClick={() => loadDemo()}>Load demo report</button>
          </div>}
          {loading && <h2 id="sample-title" className="sr-only">Inspecting {sealHost}</h2>}
        </section>
      </div>}
    </main>
    <footer className="app-footer">
      <p role="region" aria-label="Inspection security boundary">Public hosts only, on ports 80 and 443. Redirects revalidated, deadlines bounded, no scan history.</p>
      <div className="app-settings">
        <button type="button" className="mode-toggle" aria-pressed={preferences.motion} onClick={toggleMotion} title="Turn animation on or off (M)">Motion</button>
        <button type="button" className="mode-toggle" aria-pressed={preferences.presentation} onClick={togglePresentation} title="High contrast with larger type (P)">Presentation</button>
        <button type="button" className="mode-toggle" aria-pressed={preferences.shortcuts} onClick={toggleShortcuts} title="Turn single-key shortcuts on or off">Shortcuts</button>
        <a className="repo-link" href="https://github.com/Jens-ITWorx/CertScope" target="_blank" rel="noreferrer">Source, v{CERTSCOPE_VERSION}</a>
      </div>
    </footer>
  </div>;
}
