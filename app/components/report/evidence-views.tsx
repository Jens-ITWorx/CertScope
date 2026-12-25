import { useEffect, useState } from "react";
import { certificateExpiry } from "@/lib/inspect/expiry";
import { analyzeHeaders, unavailableHeaderPosture, type HeaderControlStatus, type HeaderMap } from "@/lib/inspect/headers";
import { statusForHttp } from "@/lib/inspect/http-status";
import {
  CopyIcon,
  collectorLabel,
  collectorMeta,
  compact,
  finiteNumber,
  formatCertificateName,
  formatMxRecords,
  formatUtc,
  hasValue,
  isRecord,
  terminalHttpsResult,
  triState,
} from "./report-utils";

type CopyHandler = (label: string, value: string) => Promise<boolean> | boolean | void;

function EvidenceValue({ label, value, onCopy }: { label: string; value: unknown; onCopy: CopyHandler }) {
  const text = label === "MX" ? formatMxRecords(value) : compact(value);
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1_400);
    return () => window.clearTimeout(timer);
  }, [copied]);
  return <div className="evidence-value"><span>{text}</span>{text !== "—" && <button type="button" className={copied ? "copied" : undefined} aria-label={`Copy ${label} record`} onClick={async () => { if (await onCopy(label + " record", text)) setCopied(true); }}>{copied ? <CheckIcon /> : <CopyIcon />}</button>}</div>;
}

function CheckIcon() {
  return <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path className="check-path" d="M5 12.5l4.5 4.5L19 7.5" /></svg>;
}

/** Leads a failed collector's evidence tab, so empty rows below are not mistaken for observed absences. */
export function CollectorFailure({ value, category }: { value: Record<string, unknown>; category: "dns" | "tls" | "http" }) {
  const meta = collectorMeta(value);
  if (meta.status !== "failed") return null;
  const reason = meta.errors.map((error) => isRecord(error) && hasValue(error.message) ? String(error.message) : String(error)).filter(Boolean).join("; ");
  return <p className="evidence-failed" role="note"><strong>{category.toUpperCase()} collector failed</strong>{reason ? reason + ". " : ""}Nothing below was observed.</p>;
}

export function CollectorState({ value, category }: { value: Record<string, unknown>; category: "dns" | "tls" | "http" }) {
  const meta = collectorMeta(value);
  const quiet = meta.status === "ok" && !meta.errors.length;
  return <div id={category + "-collector"} tabIndex={-1} className="collector-state">
    <p><strong>{category.toUpperCase()} collector</strong> <span className={`status-${meta.status === "ok" ? "good" : meta.status === "partial" ? "warning" : "error"}`}>{collectorLabel(meta.status).toLowerCase()}{quiet ? ", no errors" : ""}</span></p>
    {meta.errors.length > 0 && <ul>{meta.errors.map((error, index) => <li key={index}>{isRecord(error) && hasValue(error.message) ? String(error.message) : String(error)}</li>)}</ul>}
  </div>;
}

type Fact = { label: string; value: string; tone?: string; prose?: boolean };

/** Label and value pairs. Facts the report does not hold share one closing line instead of a row of dashes each. */
function Facts({ facts }: { facts: Fact[] }) {
  const known = facts.filter((fact) => fact.value !== "—");
  const unknown = facts.filter((fact) => fact.value === "—");
  return <>
    {known.length > 0 && <dl className="posture-list">{known.map((fact) => <div key={fact.label}><dt>{fact.label}</dt><dd className={(fact.prose ? "prose " : "") + (fact.tone ? "value-" + fact.tone : "")}>{fact.value}</dd></div>)}</dl>}
    {unknown.length > 0 && <p className="not-recorded">Not recorded: {unknown.map((fact) => fact.label).join(", ")}</p>}
  </>;
}

export function DnsEvidence({ dns, highlightedEvidence, onCopy }: { dns: Record<string, unknown>; highlightedEvidence: string | null; onCopy: CopyHandler }) {
  const rows: Array<[string, unknown]> = [["A", dns.a], ["AAAA", dns.aaaa], ...(Array.isArray(dns.cname) && dns.cname.length ? [["CNAME", dns.cname] as [string, unknown]] : []), ["MX", dns.mx], ["NS", dns.ns], ["TXT", dns.txt], ["SPF", dns.spf], ["DMARC", dns.dmarc]];
  const present = rows.filter(([, value]) => compact(value) !== "—");
  const absent = rows.filter(([, value]) => Array.isArray(value) && !value.length).map(([label]) => label);
  const unknown = rows.filter(([, value]) => compact(value) === "—" && !Array.isArray(value)).map(([label]) => label);
  // After a failure an empty list is not an observation that nothing exists.
  const observed = collectorMeta(dns).status === "ok";
  const spf = isRecord(dns.spfPosture) ? dns.spfPosture : null;
  const dmarc = isRecord(dns.dmarcPosture) ? dns.dmarcPosture : null;
  const lookups = isRecord(dns.spfLookups) ? dns.spfLookups : null;
  const dnssec = isRecord(dns.dnssec) ? dns.dnssec : null;
  const caa = isRecord(dns.caa) ? dns.caa : null;
  const published = (value: unknown) => Array.isArray(value) ? (value.length ? compact(value) : "Not published") : "—";
  const mail: Fact[] = [
    { label: "SPF", value: compact(spf?.status ?? dns.spf), prose: Boolean(spf) },
    { label: "SPF ends with", value: typeof spf?.allQualifier === "string" ? spf.allQualifier + "all" : "—" },
    { label: "SPF lookups", prose: true, value: lookups ? `${lookups.count}${lookups.exceeded ? " (over the limit of 10)" : lookups.complete ? " of 10" : "+ of 10 (incomplete)"}` : "—" },
    { label: "DMARC", value: compact(dmarc?.status ?? dns.dmarc), prose: Boolean(dmarc) },
    { label: "DMARC policy", value: compact(dmarc?.policy) },
    ...(dmarc?.inherited === true ? [{ label: "DMARC from", value: compact(dmarc.domain) + " (inherited)", prose: true }] : []),
    ...(dmarc?.subdomainPolicy && dmarc.subdomainPolicy !== dmarc.policy ? [{ label: "Subdomain policy", value: compact(dmarc.subdomainPolicy) }] : []),
    { label: "Records found", prose: true, value: `${Array.isArray(dns.spf) ? dns.spf.length : 0} SPF, ${Array.isArray(dns.dmarc) ? dns.dmarc.length : 0} DMARC` },
    { label: "MTA-STS", value: published(dns.mtaSts), prose: Array.isArray(dns.mtaSts) && !dns.mtaSts.length },
    { label: "TLS-RPT", value: published(dns.tlsRpt), prose: Array.isArray(dns.tlsRpt) && !dns.tlsRpt.length },
  ];
  const domain: Fact[] = [
    { label: "DNSSEC", prose: true, value: dnssec ? (dnssec.status === "signed" ? `Signed (${compact(dnssec.dsRecords)} DS${dnssec.validated ? ", validated" : ""})` : dnssec.status === "unsigned" ? "Not signed" : "Unknown") : "—" },
    { label: "CAA", prose: caa?.status !== "present", value: caa ? (caa.status === "present" ? `${!Array.isArray(caa.issue) || !caa.issue.length ? "No issue restriction" : caa.issue.every((value) => String(value).trim() === ";") ? "No CA may issue" : compact(caa.issue)}${Array.isArray(caa.issuewild) && caa.issuewild.length ? "\nwildcard " + compact(caa.issuewild) : ""} (at ${compact(caa.domain)})` : caa.status === "absent" ? "No policy (any CA may issue)" : "—") : "—" },
  ];
  return <div className="evidence-layout">
    <section id="dns-records" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "dns-records" ? "evidence-highlight" : ""}`}>
      <h3>DNS records</h3>
      <div className="evidence-table">{present.map(([label, value]) => <div className="evidence-row" key={label}><strong>{label}</strong><EvidenceValue label={label} value={value} onCopy={onCopy} /></div>)}</div>
      {observed && absent.length > 0 && <p className="not-recorded">No records published: {absent.join(", ")}</p>}
      {(unknown.length > 0 || (!observed && absent.length > 0)) && <p className="not-recorded">Not recorded: {(observed ? unknown : [...unknown, ...absent]).join(", ")}</p>}
    </section>
    <section id="dns-mail-posture" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "dns-mail-posture" ? "evidence-highlight" : ""}`}>
      <h3>Mail protection</h3>
      <Facts facts={mail} />
      <h3 className="chain-heading">Domain protection</h3>
      <Facts facts={domain} />
    </section>
    <CollectorState value={dns} category="dns" />
  </div>;
}

/** The certificate's lifetime as a line, with the moment of inspection marked on it. */
function Validity({ tls, inspectedAt }: { tls: Record<string, unknown>; inspectedAt: string }) {
  const from = Date.parse(String(tls.validFrom)), to = Date.parse(String(tls.validTo)), now = Date.parse(inspectedAt);
  if (![from, to, now].every(Number.isFinite) || to <= from) return null;
  const left = finiteNumber(tls.daysRemaining) ? tls.daysRemaining : Math.floor((to - now) / 86_400_000);
  const tone = now > to || now < from ? "bad" : certificateExpiry({ ...tls, daysRemaining: left }) === "ok" ? "steady" : "warning";
  const used = Math.max(0, Math.min(100, (now - from) / (to - from) * 100));
  const days = (count: number) => `${count} day${count === 1 ? "" : "s"}`;
  return <div className={"validity " + tone}>
    <p><strong>{now > to ? "Expired" : now < from ? "Not valid yet" : `${days(left)} left`}</strong> <span>of {days(Math.round((to - from) / 86_400_000))}</span></p>
    <div className="validity-track" aria-hidden="true"><span style={{ width: used + "%" }} /><i style={{ left: used + "%" }} /></div>
    <dl><div><dt>Valid from</dt><dd>{formatUtc(tls.validFrom)}</dd></div><div><dt>Valid to</dt><dd>{formatUtc(tls.validTo)}</dd></div></dl>
  </div>;
}

export function TlsEvidence({ tls, inspectedAt, highlightedEvidence }: { tls: Record<string, unknown>; inspectedAt: string; highlightedEvidence: string | null }) {
  const attempts = Array.isArray(tls.attempts) ? tls.attempts : [];
  const observed = collectorMeta(tls).status !== "failed";
  const legacy = isRecord(tls.legacyProtocols) ? tls.legacyProtocols : null;
  const key = isRecord(tls.key) ? tls.key : null;
  const trust = (value: unknown) => value === true ? "good" : value === false ? "bad" : "muted";
  const validity = Validity({ tls, inspectedAt });
  const identity: Fact[] = [
    { label: "Trusted chain", value: triState(tls.authorized, observed), tone: trust(tls.authorized), prose: true },
    { label: "Hostname match", value: triState(tls.hostnameValid, observed), tone: trust(tls.hostnameValid), prose: true },
    { label: "Subject", value: formatCertificateName(tls.subject) },
    { label: "Issuer", value: formatCertificateName(tls.issuer) },
    { label: "Valid names", value: compact(tls.subjectaltname).replace(/DNS:/g, "").replace(/, /g, "\n") },
    ...(validity ? [] : [{ label: "Valid from", value: formatUtc(tls.validFrom) }, { label: "Valid to", value: formatUtc(tls.validTo) }, { label: "Days remaining", value: finiteNumber(tls.daysRemaining) ? String(tls.daysRemaining) : "—" }]),
    { label: "Key", value: key ? `${compact(key.type)} ${compact(key.bits)} bit${key.curve ? " (" + compact(key.curve) + ")" : ""}` : "—" },
    { label: "Chain", value: Array.isArray(tls.chain) && tls.chain.length ? tls.chain.map(String).join("\n") : "—" },
    { label: "Fingerprint", value: compact(tls.fingerprint256) },
  ];
  const connection: Fact[] = [
    { label: "Endpoint", value: compact(tls.address) },
    { label: "Protocol", value: compact(tls.protocol) },
    { label: "Cipher", value: isRecord(tls.cipher) ? compact(tls.cipher.name) : "—" },
    { label: "ALPN", value: tls.alpn === "h2" ? "HTTP/2 (h2)" : compact(tls.alpn) },
    { label: "TLS 1.0/1.1", prose: true, value: legacy ? (legacy.status === "accepted" ? "Accepted" : legacy.status === "not-accepted" ? "Not accepted" : "Unknown") : "—", tone: legacy?.status === "accepted" ? "bad" : legacy?.status === "not-accepted" ? "good" : "muted" },
  ];
  return <div className="evidence-layout">
    <section id="tls-certificate" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "tls-certificate" ? "evidence-highlight" : ""}`}>
      <h3>Certificate</h3>
      {validity}
      <Facts facts={identity} />
    </section>
    <div className="evidence-stack">
      <section id="tls-connection" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "tls-connection" ? "evidence-highlight" : ""}`}>
        <h3>Connection</h3>
        <Facts facts={connection} />
      </section>
      <section id="tls-attempts" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "tls-attempts" ? "evidence-highlight" : ""}`}>
        <h3>Connection attempts</h3>
        {attempts.length ? <ul className="attempt-list">{attempts.map((attempt, index) => <li key={index}><strong>{compact(isRecord(attempt) ? attempt.address : null)}</strong><span>{compact(isRecord(attempt) ? attempt.error : attempt)}</span></li>)}</ul> : <p className="empty-evidence">{tls.address && !tls.error ? "The first validated endpoint completed the TLS handshake." : "No TLS connection attempt details were recorded."}</p>}
        {Array.isArray(tls.endpoints) && tls.endpoints.length > 1 && <>
          <h3 className="endpoint-heading">Certificates per address</h3>
          <ul className="attempt-list">{tls.endpoints.filter(isRecord).map((endpoint) => <li key={String(endpoint.address)}><strong>{compact(endpoint.address)}</strong><span>{"error" in endpoint ? compact(endpoint.error) : endpoint.valid ? "Valid, " + compact(endpoint.fingerprint256) : "Problem: " + compact(endpoint.problem)}</span></li>)}</ul>
          <p className="empty-evidence">{tls.certificatesIdentical === true ? "Every reachable address serves the same certificate." : tls.certificatesIdentical === false ? "Addresses serve different certificates." : "Only one address completed a handshake."}</p>
        </>}
      </section>
    </div>
    <CollectorState value={tls} category="tls" />
  </div>;
}

/** Formatted JSON with its keys and punctuation set back, so the values stand out. Very large reports stay plain. */
export function JsonText({ value }: { value: string }) {
  if (value.length > 200_000) return value;
  return value.split(/("(?:[^"\\]|\\.)*"(?::)?)/).map((part, index) => index % 2 === 0
    ? part
    : <span key={index} className={part.endsWith(":") ? "json-key" : "json-string"}>{part}</span>);
}

function controlTone(status: HeaderControlStatus) {
  return status === "strong" || status === "good" ? "good" : status === "unavailable" ? "muted" : "warning";
}

function ResponseHop({ hop, step }: { hop: Record<string, unknown>; step: number }) {
  const tone = "error" in hop ? "error" : statusForHttp(hop.status).tone;
  return <article className={`redirect-hop ${tone}`}>
    <span className="redirect-step">{step}</span>
    <div>
      <strong>{compact(hop.url)}</strong>
      {hasValue(hop.address) && <small>Validated endpoint {String(hop.address)}</small>}
      {"error" in hop && <small>{compact(hop.error)}</small>}
    </div>
    <b className={`status-chip ${tone}`}>{"error" in hop ? compact(hop.code ?? "Error") : `HTTP ${compact(hop.status)}`}</b>
  </article>;
}

export function HttpEvidence({ http, highlightedEvidence }: { http: Record<string, unknown>; highlightedEvidence: string | null }) {
  const terminal = terminalHttpsResult(http);
  const headers = terminal && isRecord(terminal.headers) ? terminal.headers as HeaderMap : null;
  const chain = Array.isArray(http.httpsChain) ? http.httpsChain.filter(isRecord) : [];
  const plain = isRecord(http.http) ? http.http : null;
  const posture = headers ? analyzeHeaders(headers) : unavailableHeaderPosture();
  const observedPlain = plain !== null && !("error" in plain);
  const observedRedirectTarget = isRecord(http.httpRedirectTarget) && "validated" in http.httpRedirectTarget;
  const labels: Record<string, string> = { hsts: "HSTS", csp: "CSP", nosniff: "Nosniff", "referrer-policy": "Referrer-Policy", "frame-protection": "Frame protection" };
  const headerNames = ["strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy", "x-frame-options", "permissions-policy", "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy", "content-security-policy-report-only", "alt-svc", "server", "x-powered-by"];
  const cookies = terminal && Array.isArray(terminal.cookies) ? terminal.cookies.filter(isRecord) : [];
  return <div className="evidence-layout http-evidence-layout">
    <section id="http-redirect-chain" tabIndex={-1} className={`evidence-card redirect-evidence ${highlightedEvidence === "http-redirect-chain" ? "evidence-highlight" : ""}`}>
      <h3>Plain HTTP probe</h3>
      {plain ? <ResponseHop hop={plain} step={1} /> : <p className="empty-evidence">No plain HTTP response was recorded.</p>}
      <dl className="posture-list redirect-facts">
        {hasValue(plain?.location) && <div><dt>Location</dt><dd>{compact(plain?.location)}</dd></div>}
        <div><dt>Validated target</dt><dd className="prose">{triState(isRecord(http.httpRedirectTarget) ? http.httpRedirectTarget.validated : undefined, observedRedirectTarget)}</dd></div>
        <div><dt>HTTPS redirect</dt><dd className="prose">{triState(http.httpRedirectsToHttps, observedPlain && !(isRecord(http.httpRedirectTarget) && "error" in http.httpRedirectTarget))}</dd></div>
      </dl>
      <h3 className="chain-heading">HTTPS redirect chain</h3>
      <p className="empty-evidence">Starts with a separate request to the inspected host.</p>
      {chain.length ? <ol className="redirect-flow">{chain.map((hop, index) => <li key={index}>
        {index > 0 && !("error" in hop) && <div className="redirect-connector" aria-hidden="true">↓</div>}
        <ResponseHop hop={hop} step={index + 1} />
      </li>)}</ol> : <p className="empty-evidence">No HTTPS response was recorded.</p>}
      {http.httpsDowngrade === true && <p className="inline-alert error">HTTPS downgrade blocked before the HTTP target was requested.</p>}
    </section>
    <section id="http-header-posture" tabIndex={-1} className={`evidence-card header-evidence ${highlightedEvidence === "http-header-posture" ? "evidence-highlight" : ""}`}><header className="evidence-card-heading"><div><p>Final HTTPS response</p><h3>Security header posture</h3></div><span className="status-badge">{posture.aggregate.label}</span></header><div className="header-matrix">{posture.controls.map((control) => <div key={control.id} title={control.reason}><span>{labels[control.id]}</span><strong className={`value-${controlTone(control.status)}`}><span className={`severity-mark ${controlTone(control.status) === "muted" ? "info" : controlTone(control.status)}`} aria-hidden="true" />{control.status[0].toUpperCase() + control.status.slice(1)}</strong><small>{control.reason}</small></div>)}</div>{headers ? <><details id="http-normalized-headers" tabIndex={-1} className="header-details"><summary>Show normalized header evidence</summary><ul className="header-list">{headerNames.map((name) => <li key={name}><span>{name}</span><code>{compact(headers[name])}</code></li>)}</ul></details>{cookies.length > 0 && <details id="http-cookie-evidence" tabIndex={-1} className="header-details"><summary>Cookies set by the final response ({cookies.length}), values are never stored</summary><ul className="header-list">{cookies.map((cookie, index) => <li key={String(cookie.name) + index}><span>{compact(cookie.name)}</span><code>{[cookie.secure ? "Secure" : "no Secure", cookie.httpOnly ? "HttpOnly" : "no HttpOnly", cookie.sameSite ? "SameSite=" + String(cookie.sameSite) : "no SameSite"].join(", ")}</code></li>)}</ul></details>}</> : <p className="empty-evidence">Header controls require a terminal HTTPS response.</p>}</section><CollectorState value={http} category="http" /></div>;
}
