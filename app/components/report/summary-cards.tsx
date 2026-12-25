import { certificateExpiry } from "@/lib/inspect/expiry";
import type { analyzeHeaders } from "@/lib/inspect/headers";
import { collectorLabel, collectorMeta, compact, finiteNumber, formatMxRecords, triState, type Tab } from "./report-utils";

/** Collectors: the few facts per collector worth seeing before opening its tab. */
export function SummaryCards({ dns, tls, http, tlsStatus, httpStatus, redirectCount, responseCount, headerPosture, onOpenTab }: {
  dns: Record<string, unknown>;
  tls: Record<string, unknown>;
  http: Record<string, unknown>;
  tlsStatus: string;
  httpStatus: { label: string; tone: string };
  redirectCount: number;
  responseCount: number;
  headerPosture: ReturnType<typeof analyzeHeaders> | null;
  onOpenTab: (tab: Tab) => void;
}) {
  const dnsRows: Array<[string, unknown]> = [["A", dns.a], ["AAAA", dns.aaaa], ["MX", dns.mx], ["NS", dns.ns], ["SPF", dns.spf], ["DMARC", dns.dmarc]];
  const tlsObserved = collectorMeta(tls).status !== "failed";
  return <details className="report-section collector-glance">
    <summary className="section-heading">
      <h2 id="collectors-title">Collectors</h2>
      <span className="section-aside">DNS {collectorLabel(collectorMeta(dns).status).toLowerCase()}, TLS {tlsStatus.toLowerCase()}, HTTP {httpStatus.label.toLowerCase()}</span>
    </summary>
    <div className="glance-grid">
      <article className="glance-column dns-glance ink-dns">
        <header><h3>DNS</h3><span className="status-text">{collectorLabel(collectorMeta(dns).status)}</span></header>
        <dl className="glance-list">
          {dnsRows.map(([key, value]) => <div className="glance-row" key={key}><dt>{key}</dt><dd>{key === "MX" ? formatMxRecords(value) : compact(value)}</dd></div>)}
        </dl>
        <button type="button" className="text-button" onClick={() => onOpenTab("dns")}>View DNS evidence</button>
      </article>
      <article className="glance-column tls-glance ink-tls">
        <header><h3>TLS</h3><span className="status-text">{tlsStatus}</span></header>
        <dl className="glance-list">
          <div className="glance-row"><dt>Protocol</dt><dd>{compact(tls.protocol)}</dd></div>
          <div className="glance-row"><dt>Endpoint</dt><dd>{compact(tls.address)}</dd></div>
          <div className="glance-row"><dt>Hostname match</dt><dd>{triState(tls.hostnameValid, tlsObserved)}</dd></div>
          <div className="glance-row"><dt>Days remaining</dt><dd className={["expired", "critical", "warning"].includes(certificateExpiry(tls) ?? "") ? "value-warning" : ""}>{finiteNumber(tls.daysRemaining) ? `${tls.daysRemaining} days` : "—"}</dd></div>
        </dl>
        <button type="button" className="text-button" onClick={() => onOpenTab("tls")}>View TLS evidence</button>
      </article>
      <article className="glance-column http-glance ink-http">
        <header><h3>HTTP</h3><span className={"status-text tone-" + httpStatus.tone}>{httpStatus.label}</span></header>
        <dl className="glance-list">
          <div className="glance-row"><dt>Final URL</dt><dd>{compact(http.finalUrl)}</dd></div>
          <div className="glance-row"><dt>Redirects</dt><dd>{responseCount ? `${redirectCount} of ${responseCount} responses` : "—"}</dd></div>
          <div className="glance-row"><dt>HSTS</dt><dd>{headerPosture ? headerPosture.hsts.status : "—"}</dd></div>
          <div className="glance-row"><dt>CSP</dt><dd>{headerPosture ? headerPosture.csp.status : "—"}</dd></div>
        </dl>
        <button type="button" className="text-button" onClick={() => onOpenTab("http")}>View HTTP evidence</button>
      </article>
    </div>
  </details>;
}
