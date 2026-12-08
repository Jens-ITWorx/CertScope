import type { analyzeHeaders } from "@/lib/inspect/headers";
import { collectorLabel, collectorMeta, compact, finiteNumber, formatMxRecords, triState, type Tab } from "./report-utils";

/** The three overview cards that summarize each collector and link to its tab. */
export function SummaryCards({ dns, tls, http, tlsVerified, tlsStatus, httpStatus, redirectCount, responseCount, headerPosture, onOpenTab }: {
  dns: Record<string, unknown>;
  tls: Record<string, unknown>;
  http: Record<string, unknown>;
  tlsVerified: boolean;
  tlsStatus: string;
  httpStatus: { label: string; tone: string };
  redirectCount: number;
  responseCount: number;
  headerPosture: ReturnType<typeof analyzeHeaders> | null;
  onOpenTab: (tab: Tab) => void;
}) {
  const dnsRows: Array<[string, unknown]> = [["A", dns.a], ["AAAA", dns.aaaa], ["MX", dns.mx], ["NS", dns.ns], ["SPF", dns.spf], ["DMARC", dns.dmarc]];
  return <section className="detail-grid" aria-label="Evidence summary">
    <article className="detail-card dns-card">
      <header><h3>DNS summary</h3><span className="status-badge">{collectorLabel(collectorMeta(dns).status)}</span></header>
      <dl className="summary-list">
        {dnsRows.map(([key, value]) => <div className="summary-row" key={key}><dt>{key}</dt><dd>{key === "MX" ? formatMxRecords(value) : compact(value)}</dd></div>)}
      </dl>
      <button type="button" className="card-link" onClick={() => onOpenTab("dns")}>View DNS evidence →</button>
    </article>
    <article className="detail-card tls-card">
      <header><h3>TLS summary</h3><span className={"status-badge " + (tlsVerified ? "complete" : "partial")}>{tlsStatus}</span></header>
      <dl className="summary-list">
        <div><dt>Protocol</dt><dd>{compact(tls.protocol)}</dd></div>
        <div><dt>Endpoint</dt><dd>{compact(tls.address)}</dd></div>
        <div><dt>Hostname match</dt><dd>{triState(tls.hostnameValid, collectorMeta(tls).status !== "failed")}</dd></div>
        <div><dt>Days remaining</dt><dd>{finiteNumber(tls.daysRemaining) ? tls.daysRemaining : "Unavailable"}</dd></div>
      </dl>
      <button type="button" className="card-link" onClick={() => onOpenTab("tls")}>View TLS evidence →</button>
    </article>
    <article className="detail-card http-card">
      <header><h3>HTTP summary</h3><span className={"status-badge " + httpStatus.tone}>{httpStatus.label}</span></header>
      <dl className="summary-list">
        <div><dt>HTTPS endpoint</dt><dd>{compact(http.finalUrl)}</dd></div>
        <div><dt>Redirects</dt><dd>{responseCount ? `${redirectCount} of ${responseCount} responses` : "Unavailable"}</dd></div>
        <div><dt>HSTS</dt><dd>{headerPosture ? headerPosture.hsts.status : "Unavailable"}</dd></div>
        <div><dt>Content-Security-Policy</dt><dd>{headerPosture ? headerPosture.csp.status : "Unavailable"}</dd></div>
      </dl>
      <button type="button" className="card-link" onClick={() => onOpenTab("http")}>View HTTP evidence →</button>
    </article>
  </section>;
}
