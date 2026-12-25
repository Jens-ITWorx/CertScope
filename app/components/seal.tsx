import { useId, useMemo, type ReactNode } from "react";
import type { ReportModel } from "@/lib/inspect/report-model";
import { buildSeal, SEAL_SIZE } from "@/lib/inspect/seal";

/**
 * Draws the seal of one host. Decorative for assistive technology: every fact
 * in it (scores, deductions, missing collectors) is also text nearby.
 */
export function Seal({ host, model, linkedFindingId = null, working = false, legend = false, children }: {
  host: string;
  /** Null draws the blank, uninked seal of a name that has not been inspected. */
  model: ReportModel | null;
  linkedFindingId?: string | null;
  working?: boolean;
  /** Prints the key to the three rings around the edge, as microprint on a banknote. */
  legend?: boolean;
  children?: ReactNode;
}) {
  const id = useId();
  const rings = useMemo(() => buildSeal(host, model), [host, model]);
  return <div className={"seal" + (model ? "" : " blank") + (working ? " working" : "")}>
    <svg viewBox={`0 0 ${SEAL_SIZE} ${SEAL_SIZE}`} aria-hidden="true" focusable="false">
      {/* Iris printing: security printers let one ink run into the next across the sheet. */}
      <defs>{rings.map((ring) => <linearGradient key={ring.category} id={id + ring.category} gradientUnits="userSpaceOnUse" x1={SEAL_SIZE * 0.2} y1="0" x2={SEAL_SIZE * 0.8} y2={SEAL_SIZE} className={"ink-" + ring.category}><stop className="iris-from" offset="0" /><stop className="iris-to" offset="1" /></linearGradient>)}</defs>
      {rings.map((ring) => <g key={ring.category} className={`seal-ring ink-${ring.category}${ring.observed ? "" : " missing"}`}>
        {/* Trigonometry may round differently in another browser engine than on the server. */}
        <path className="seal-weave" stroke={model && ring.observed ? `url(#${id + ring.category})` : undefined} d={ring.weave} suppressHydrationWarning />
        {ring.cuts.map((cut) => <path key={cut.id} className={`seal-cut severity-${cut.severity}${linkedFindingId === cut.id ? " linked" : ""}`} d={cut.path} suppressHydrationWarning />)}
      </g>)}
      {legend && <>
        <path id={id + "edge"} d="M2000 -90a2090 2090 0 1 1 -1 0" fill="none" />
        <text className="seal-legend" textLength="12900"><textPath href={`#${id}edge`}>
          <tspan className="ink-dns">Outer ring: DNS. Address records, mail routing, SPF, DMARC, MTA-STS, CAA and DNSSEC. </tspan>
          <tspan className="ink-tls">Middle ring: TLS. Chain, hostname, validity, protocol and key. </tspan>
          <tspan className="ink-http">Inner ring: HTTP. Redirects, final status and security headers. </tspan>
        </textPath></text>
      </>}
    </svg>
    {children && <div className="seal-center">{children}</div>}
  </div>;
}

/** The mark: a braided ring with one piece broken out. Geometry is shared with app/icon.svg. */
export function SealMark() {
  return <svg viewBox="0 0 64 64" aria-hidden="true"><path className="mark-weave" d="M38.8 5.7L40.2 6.6L41.1 8.6L41.6 11.2L41.6 14.0L41.4 16.7L41.2 18.9L41.3 20.3L42.0 20.9L43.4 20.7L45.4 20.2L48.1 19.5L50.9 19.0L53.6 19.0L55.6 19.6L56.8 20.9L56.9 22.6L56.0 24.5L54.2 26.5L52.0 28.3L49.8 29.8L48.0 31.0L46.9 32.0L46.9 32.8L47.9 33.9L49.6 35.1L51.8 36.8L53.9 38.7L55.6 40.8L56.4 42.8L56.2 44.5L54.9 45.6L52.8 46.1L50.2 46.0L47.4 45.3L44.8 44.5L42.7 43.8L41.3 43.6L40.6 44.2L40.4 45.6L40.5 47.7L40.6 50.4L40.4 53.3L39.8 55.9L38.8 57.8L37.3 58.7L35.7 58.4L34.0 57.1L32.4 54.9L31.1 52.3L30.2 49.8L29.4 47.8L28.7 46.6L27.9 46.3L26.7 47.1L25.0 48.5L23.0 50.2L20.6 51.9L18.2 53.0L16.1 53.4L14.5 52.8L13.6 51.3L13.6 49.2L14.3 46.6L15.6 44.0L16.9 41.7L18.1 39.8L18.6 38.5L18.2 37.7L16.9 37.2L14.8 36.8L12.1 36.3L9.4 35.5L7.0 34.3L5.4 32.9L4.8 31.3L5.4 29.7L7.1 28.3L9.6 27.3L12.4 26.6L15.0 26.3L17.2 26.0L18.5 25.6L18.9 24.8L18.5 23.4M35.7 17.7L36.7 17.4L38.1 16.3L40.0 14.7L42.2 12.9L44.6 11.5L46.9 10.7L48.8 10.8L50.0 11.8L50.5 13.7L50.1 16.1L49.1 18.7L47.7 21.2L46.4 23.3L45.6 24.9L45.5 25.9L46.3 26.6L48.1 27.0L50.5 27.4L53.3 28.1L55.9 29.1L58.0 30.4L59.1 31.9L59.0 33.5L57.8 35.0L55.7 36.2L53.0 37.1L50.3 37.6L47.8 37.9L46.0 38.2L45.2 38.8L45.2 39.8L46.0 41.5L47.1 43.6L48.3 46.2L49.2 48.9L49.5 51.3L48.9 53.1L47.6 54.1L45.7 54.1L43.5 53.2L41.2 51.6L39.0 49.7L37.3 48.0L35.9 46.8L34.9 46.5L34.1 47.2L33.3 48.8L32.3 51.1L31.1 53.6L29.6 56.0L27.8 57.7L26.1 58.4L24.5 58.0L23.3 56.5L22.6 54.2L22.4 51.4L22.5 48.6L22.8 46.1L22.8 44.3L22.5 43.3L21.4 43.1L19.7 43.5L17.3 44.2L14.5 44.8L11.7 45.0L9.3 44.7L7.7 43.8L7.0 42.3L7.4 40.5L8.8 38.5L10.8 36.6L13.1 34.9L15.2 33.6L16.7 32.5L17.2 31.6L16.7 30.7L15.3 29.5L13.3 28.1L11.1 26.3L9.2 24.3L7.9 22.2L7.6 20.3L8.3 18.9L10.0 18.1" /><path className="mark-cut" d="M17.1 15.1L18.5 14.0L19.9 13.0L21.5 12.1L23.1 11.4L24.7 10.7L26.4 10.2L28.1 9.8L29.9 9.6" /></svg>;
}
