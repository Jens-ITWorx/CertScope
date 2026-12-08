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
  hasValue,
  isRecord,
  terminalHttpsResult,
  triState,
} from "./report-utils";

type CopyHandler = (label: string, value: string) => void;

function EvidenceValue({ label, value, onCopy }: { label: string; value: unknown; onCopy: CopyHandler }) {
  const text = label === "MX" ? formatMxRecords(value) : compact(value);
  return <div className="evidence-value"><span>{text}</span><button type="button" aria-label={`Copy ${label} evidence`} onClick={() => onCopy(label, text)}><CopyIcon /></button></div>;
}

export function CollectorState({ value, category }: { value: Record<string, unknown>; category: "dns" | "tls" | "http" }) {
  const meta = collectorMeta(value);
  return <div id={category + "-collector"} tabIndex={-1} className="collector-state"><div><strong>{category.toUpperCase()} collector</strong><span className={`status-${meta.status === "ok" ? "good" : meta.status === "partial" ? "warning" : "error"}`}>{collectorLabel(meta.status)}</span></div>{meta.errors.length ? <ul>{meta.errors.map((error, index) => <li key={index}>{isRecord(error) && hasValue(error.message) ? String(error.message) : String(error)}</li>)}</ul> : <p>No collector errors recorded.</p>}</div>;
}

export function DnsEvidence({ dns, highlightedEvidence, onCopy }: { dns: Record<string, unknown>; highlightedEvidence: string | null; onCopy: CopyHandler }) {
  const rows: Array<[string, unknown]> = [["A", dns.a], ["AAAA", dns.aaaa], ["MX", dns.mx], ["NS", dns.ns], ["TXT", dns.txt], ["SPF", dns.spf], ["DMARC", dns.dmarc]];
  const spfPosture = isRecord(dns.spfPosture) ? dns.spfPosture : null;
  const dmarcPosture = isRecord(dns.dmarcPosture) ? dns.dmarcPosture : null;
  return <div className="evidence-layout"><section id="dns-records" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "dns-records" ? "evidence-highlight" : ""}`}><h3>DNS records</h3><div className="evidence-table">{rows.map(([label, value]) => <div className="evidence-row" key={label}><strong>{label}</strong><EvidenceValue label={label} value={value} onCopy={onCopy} /></div>)}</div></section><section id="dns-mail-posture" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "dns-mail-posture" ? "evidence-highlight" : ""}`}><h3>Parsed mail posture</h3><dl className="posture-list"><div><dt>SPF</dt><dd>{compact(spfPosture?.status ?? dns.spf)}</dd></div><div><dt>SPF terminal all</dt><dd>{compact(spfPosture?.allQualifier ?? "Unavailable")}</dd></div><div><dt>SPF lookups</dt><dd>{isRecord(dns.spfLookups) ? `${dns.spfLookups.count}${dns.spfLookups.exceeded ? " (over the limit of 10)" : dns.spfLookups.complete ? " of 10" : "+ of 10 (incomplete)"}` : "Unavailable"}</dd></div><div><dt>DMARC</dt><dd>{compact(dmarcPosture?.status ?? dns.dmarc)}</dd></div><div><dt>MTA-STS</dt><dd>{Array.isArray(dns.mtaSts) ? (dns.mtaSts.length ? compact(dns.mtaSts) : "Not published") : "Unavailable"}</dd></div><div><dt>TLS-RPT</dt><dd>{Array.isArray(dns.tlsRpt) ? (dns.tlsRpt.length ? compact(dns.tlsRpt) : "Not published") : "Unavailable"}</dd></div><div><dt>DNSSEC</dt><dd>{isRecord(dns.dnssec) ? (dns.dnssec.status === "signed" ? `Signed (${compact(dns.dnssec.dsRecords)} DS${dns.dnssec.validated ? ", validated" : ""})` : dns.dnssec.status === "unsigned" ? "Not signed" : "Unknown") : "Unavailable"}</dd></div><div><dt>CAA</dt><dd>{isRecord(dns.caa) ? (dns.caa.status === "present" ? `${compact(dns.caa.issue)}${Array.isArray(dns.caa.issuewild) && dns.caa.issuewild.length ? " · wildcard " + compact(dns.caa.issuewild) : ""} (at ${compact(dns.caa.domain)})` : dns.caa.status === "absent" ? "No policy (any CA may issue)" : "Unavailable") : "Unavailable"}</dd></div><div><dt>Policy</dt><dd>{compact(dmarcPosture?.policy ?? "Unavailable")}</dd></div><div><dt>Records</dt><dd>{Array.isArray(dns.dmarc) ? dns.dmarc.length : 0} DMARC / {Array.isArray(dns.spf) ? dns.spf.length : 0} SPF</dd></div></dl></section><CollectorState value={dns} category="dns" /></div>;
}

export function TlsEvidence({ tls, highlightedEvidence }: { tls: Record<string, unknown>; highlightedEvidence: string | null }) {
  const attempts = Array.isArray(tls.attempts) ? tls.attempts : [];
  const status = collectorMeta(tls).status;
  return <div className="evidence-layout"><section id="tls-certificate" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "tls-certificate" ? "evidence-highlight" : ""}`}><h3>Certificate</h3><dl className="posture-list"><div><dt>Protocol</dt><dd>{compact(tls.protocol)}</dd></div><div><dt>Cipher</dt><dd>{isRecord(tls.cipher) ? compact(tls.cipher.name) : "Unavailable"}</dd></div><div><dt>ALPN</dt><dd>{tls.alpn === "h2" ? "HTTP/2 (h2)" : compact(tls.alpn ?? "Unavailable")}</dd></div><div><dt>TLS 1.0/1.1</dt><dd className={isRecord(tls.legacyProtocols) && tls.legacyProtocols.status === "accepted" ? "value-bad" : isRecord(tls.legacyProtocols) && tls.legacyProtocols.status === "not-accepted" ? "value-good" : "value-muted"}>{isRecord(tls.legacyProtocols) ? (tls.legacyProtocols.status === "accepted" ? "Accepted" : tls.legacyProtocols.status === "not-accepted" ? "Not accepted" : "Unknown") : "Unavailable"}</dd></div><div><dt>Key</dt><dd>{isRecord(tls.key) ? `${compact(tls.key.type)} ${compact(tls.key.bits)} bit${tls.key.curve ? " · " + compact(tls.key.curve) : ""}` : "Unavailable"}</dd></div><div><dt>Chain</dt><dd>{Array.isArray(tls.chain) && tls.chain.length ? tls.chain.map(String).join(" → ") : "Unavailable"}</dd></div><div><dt>Endpoint</dt><dd>{compact(tls.address)}</dd></div><div><dt>Authorized</dt><dd className={tls.authorized === true ? "value-good" : tls.authorized === false ? "value-bad" : "value-muted"}>{triState(tls.authorized, status !== "failed")}</dd></div><div><dt>Hostname match</dt><dd className={tls.hostnameValid === true ? "value-good" : tls.hostnameValid === false ? "value-bad" : "value-muted"}>{triState(tls.hostnameValid, status !== "failed")}</dd></div><div><dt>Issuer</dt><dd>{formatCertificateName(tls.issuer)}</dd></div><div><dt>Subject</dt><dd>{formatCertificateName(tls.subject)}</dd></div><div><dt>SANs</dt><dd>{compact(tls.subjectaltname)}</dd></div><div><dt>Valid from</dt><dd>{compact(tls.validFrom)}</dd></div><div><dt>Valid to</dt><dd>{compact(tls.validTo)}</dd></div><div><dt>Days remaining</dt><dd className={finiteNumber(tls.daysRemaining) && tls.daysRemaining <= 30 ? "value-warning" : "value-muted"}>{finiteNumber(tls.daysRemaining) ? `${tls.daysRemaining} days` : "Unavailable"}</dd></div><div><dt>Fingerprint</dt><dd>{compact(tls.fingerprint256)}</dd></div></dl></section><section id="tls-attempts" tabIndex={-1} className={`evidence-card ${highlightedEvidence === "tls-attempts" ? "evidence-highlight" : ""}`}><h3>Connection attempts</h3>{attempts.length ? <ul className="attempt-list">{attempts.map((attempt, index) => <li key={index}><strong>{compact(isRecord(attempt) ? attempt.address : null)}</strong><span>{compact(isRecord(attempt) ? attempt.error : attempt)}</span></li>)}</ul> : <p className="empty-evidence">{tls.address && !tls.error ? "The first validated endpoint completed the TLS handshake." : "No TLS connection attempt details were recorded."}</p>}{Array.isArray(tls.endpoints) && tls.endpoints.length > 1 && <><h3 className="endpoint-heading">Certificates per address</h3><ul className="attempt-list">{tls.endpoints.filter(isRecord).map((endpoint) => <li key={String(endpoint.address)}><strong>{compact(endpoint.address)}</strong><span>{"error" in endpoint ? compact(endpoint.error) : endpoint.valid ? "Valid · " + compact(endpoint.fingerprint256) : "Problem: " + compact(endpoint.problem)}</span></li>)}</ul><p className="empty-evidence">{tls.certificatesIdentical === true ? "Every reachable address serves the same certificate." : tls.certificatesIdentical === false ? "Addresses serve different certificates." : "Only one address completed a handshake."}</p></>}<CollectorState value={tls} category="tls" /></section></div>;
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
      {hasValue(hop.address) && <small>Validated endpoint · {String(hop.address)}</small>}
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
        <div><dt>Validated target</dt><dd>{triState(isRecord(http.httpRedirectTarget) ? http.httpRedirectTarget.validated : undefined, observedRedirectTarget)}</dd></div>
        <div><dt>HTTPS redirect</dt><dd>{triState(http.httpRedirectsToHttps, observedPlain && !(isRecord(http.httpRedirectTarget) && "error" in http.httpRedirectTarget))}</dd></div>
      </dl>
      <h3 className="chain-heading">HTTPS redirect chain</h3>
      <p className="empty-evidence">Starts with a separate request to the inspected host.</p>
      {chain.length ? <ol className="redirect-flow">{chain.map((hop, index) => <li key={index}>
        {index > 0 && !("error" in hop) && <div className="redirect-connector" aria-hidden="true">↓</div>}
        <ResponseHop hop={hop} step={index + 1} />
      </li>)}</ol> : <p className="empty-evidence">No HTTPS response was recorded.</p>}
      {http.httpsDowngrade === true && <p className="inline-alert error">HTTPS downgrade blocked before the HTTP target was requested.</p>}
    </section>
    <section id="http-header-posture" tabIndex={-1} className={`evidence-card header-evidence ${highlightedEvidence === "http-header-posture" ? "evidence-highlight" : ""}`}><header className="evidence-card-heading"><div><p>Final HTTPS response</p><h3>Security header posture</h3></div><span className="status-badge">{posture.aggregate.label}</span></header><div className="header-matrix">{posture.controls.map((control) => <div key={control.id} title={control.reason}><span>{labels[control.id]}</span><strong className={`value-${controlTone(control.status)}`}>{control.status}</strong><small>{control.reason}</small></div>)}</div>{headers ? <><details id="http-normalized-headers" tabIndex={-1} className="header-details"><summary>Show normalized header evidence</summary><ul className="header-list">{headerNames.map((name) => <li key={name}><span>{name}</span><code>{compact(headers[name])}</code></li>)}</ul></details>{cookies.length > 0 && <details id="http-cookie-evidence" tabIndex={-1} className="header-details"><summary>Cookies set by the final response ({cookies.length}) · values are never stored</summary><ul className="header-list">{cookies.map((cookie, index) => <li key={String(cookie.name) + index}><span>{compact(cookie.name)}</span><code>{[cookie.secure ? "Secure" : "no Secure", cookie.httpOnly ? "HttpOnly" : "no HttpOnly", cookie.sameSite ? "SameSite=" + String(cookie.sameSite) : "no SameSite"].join(" · ")}</code></li>)}</ul></details>}</> : <p className="empty-evidence">Header controls require a terminal HTTPS response.</p>}</section><CollectorState value={http} category="http" /></div>;
}
