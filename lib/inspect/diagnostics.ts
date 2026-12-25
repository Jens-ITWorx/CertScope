import { isSpfRecord, summarizeDmarc, summarizeSpf } from "./dns";
import { certificateExpiry, certificateLifetimeDays } from "./expiry";
import { analyzeHeaders, type HeaderMap } from "./headers";
import type { Finding } from "./types";
import type { DnsEvidence, HttpEvidence, TlsEvidence } from "./evidence";

type Context = {
  dns: DnsEvidence;
  tls: TlsEvidence;
  http: HttpEvidence;
  /** Parsed once per evaluation from the terminal HTTPS response, or null without one. */
  headerPosture: ReturnType<typeof analyzeHeaders> | null;
};
type ProbeError = { probe?: string; message?: string };

export type DiagnosticRule = { id: string; evaluate: (context: Context) => Finding | null };

type WithMeta = { _meta?: unknown };
const meta = (value: WithMeta) => value._meta as Record<string, unknown> | undefined;
const metaStatus = (value: WithMeta) => {
  const status = meta(value)?.status;
  return status === "ok" || status === "partial" || status === "failed" ? status : "failed";
};
const probeFailed = (value: WithMeta, probe: string) => {
  const errors = meta(value)?.errors;
  return Array.isArray(errors) && errors.some((error) =>
    typeof error === "object" && error !== null &&
    String((error as ProbeError).probe ?? "").toUpperCase() === probe.toUpperCase(),
  );
};
const finiteNumber = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);
const httpStatus = (value: unknown): value is number => finiteNumber(value) && Number.isInteger(value) && value >= 100 && value <= 599;
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null;
/**
 * An alias (CNAME) has no records of its own: every MX, NS or TXT answer for it
 * describes the target. Judging the alias by them would report the mail setup
 * of another name, so rules about "this domain" stay silent.
 */
const isAlias = (dns: DnsEvidence) => (Array.isArray(dns.cname) && dns.cname.length > 0) || probeFailed(dns, "CNAME");
const isZoneApex = (dns: DnsEvidence) => !isAlias(dns) && Array.isArray(dns.ns) && dns.ns.length > 0;
const hasMailService = (dns: DnsEvidence) => !isAlias(dns) && Array.isArray(dns.mx) && dns.mx.some((record) => {
  if (!isRecord(record)) return false;
  const exchange = record.exchange;
  const normalizedExchange = typeof exchange === "string" ? exchange.trim() : "";
  return normalizedExchange !== "" && normalizedExchange !== ".";
});
const hasInvalidMx = (dns: DnsEvidence) => Array.isArray(dns.mx) && dns.mx.some((record) => {
  if (!isRecord(record) || typeof record.exchange !== "string") return true;
  const exchange = record.exchange.trim();
  if (!exchange || exchange === ".") return record.priority !== 0;
  return record.priority !== undefined && (!finiteNumber(record.priority) || !Number.isInteger(record.priority) || record.priority < 0 || record.priority > 65_535);
});
const spfRecords = (dns: DnsEvidence) => Array.isArray(dns.spf) ? dns.spf.filter(isSpfRecord) : [];
const dmarcRecords = (dns: DnsEvidence) => Array.isArray(dns.dmarc) ? dns.dmarc.filter((value): value is string => typeof value === "string") : [];
/** The collector's posture knows redirects and inherited records; older or imported evidence only has the records. */
const spfPosture = (dns: DnsEvidence) => isRecord(dns.spfPosture) && typeof dns.spfPosture.status === "string" ? dns.spfPosture : summarizeSpf(spfRecords(dns));
const dmarcPosture = (dns: DnsEvidence) => isRecord(dns.dmarcPosture) && typeof dns.dmarcPosture.status === "string" ? dns.dmarcPosture : summarizeDmarc(dmarcRecords(dns));
/** An inherited policy concerns a host only when that host handles mail itself. */
const dmarcConcernsHost = (dns: DnsEvidence) => dmarcPosture(dns).inherited !== true || hasMailService(dns);
const validityLeft = (tls: TlsEvidence) => {
  const lifetime = certificateLifetimeDays(tls);
  return tls.daysRemaining + " day(s) of " + (lifetime === null ? "certificate validity" : "the certificate's " + Math.round(lifetime) + "-day lifetime") + " remain";
};
const inheritedFrom = (dns: DnsEvidence) => {
  const posture = dmarcPosture(dns);
  return posture.inherited === true && typeof posture.domain === "string" ? " The policy is inherited from " + posture.domain + "." : "";
};
/** CAA only restricts issuance through an issue property; "issue ;" names no CA at all. */
const caaIssuers = (dns: DnsEvidence) => isRecord(dns.caa) && Array.isArray(dns.caa.issue)
  ? dns.caa.issue.map((value) => String(value).trim()).filter((value) => value.split(";")[0].trim() !== "") : [];
const caaRestricts = (dns: DnsEvidence) => isRecord(dns.caa) && dns.caa.status === "present" && Array.isArray(dns.caa.issue) && dns.caa.issue.length > 0;

const plainHttpResult = (http: HttpEvidence) => {
  const result = http.http;
  return isRecord(result) && !("error" in result) ? result : null;
};
const terminalHttpsResult = (http: HttpEvidence) => {
  const chain = Array.isArray(http.httpsChain) ? http.httpsChain.filter(isRecord) : [];
  const last = chain.at(-1);
  return last && !("error" in last) ? last : null;
};
const terminalHeaders = (http: HttpEvidence) => {
  const terminal = terminalHttpsResult(http);
  if (!terminal || !isRecord(terminal.headers)) return null;
  return terminal.headers as HeaderMap;
};
const hasChainCode = (http: HttpEvidence, code: string) =>
  Array.isArray(http.httpsChain) && http.httpsChain.some((hop) => isRecord(hop) && hop.code === code);
const hasBlockedRedirect = (http: HttpEvidence) =>
  hasChainCode(http, "REDIRECT_TARGET_BLOCKED") || hasChainCode(http, "INVALID_REDIRECT") ||
  (isRecord(http.httpRedirectTarget) && (http.httpRedirectTarget.code === "REDIRECT_TARGET_BLOCKED" || http.httpRedirectTarget.code === "INVALID_REDIRECT"));
const terminalCookies = (http: HttpEvidence) => {
  const terminal = terminalHttpsResult(http);
  return terminal && Array.isArray(terminal.cookies) ? terminal.cookies.filter(isRecord) : [];
};
/** The chain reports an expired certificate while the leaf's own dates are known to be fine. */
const chainCertificateExpired = (tls: TlsEvidence) =>
  String(tls.authorizationError ?? "").toUpperCase().includes("CERT_HAS_EXPIRED") && finiteNumber(tls.daysRemaining) && tls.daysRemaining >= 0;

export const DIAGNOSTIC_RULES: DiagnosticRule[] = [
  {
    id: "collector.dns_partial",
    evaluate: ({ dns }) => metaStatus(dns) !== "ok" ? {
      id: "collector.dns_partial", category: "dns", severity: "info",
      title: "Some DNS probes were incomplete",
      summary: "At least one DNS record-type query failed; available evidence is still shown.",
      evidence: ["dns._meta"],
      remediation: "Retry later or compare against an authoritative resolver before acting on missing records.",
      scoreImpact: 0,
    } : null,
  },
  {
    id: "collector.tls_partial",
    evaluate: ({ tls }) => metaStatus(tls) !== "ok" && tls.refused !== true ? {
      id: "collector.tls_partial", category: "tls", severity: "info",
      title: "TLS probe was incomplete",
      summary: "Some TLS evidence is unavailable from this inspector. The coverage gap has no score impact.",
      evidence: ["tls._meta"],
      remediation: "Retry from the expected network path and inspect the TLS probe evidence.",
      scoreImpact: 0,
    } : null,
  },
  {
    id: "collector.http_partial",
    evaluate: ({ http }) => metaStatus(http) !== "ok" ? {
      id: "collector.http_partial", category: "http", severity: "info",
      title: "Some HTTP probes were incomplete",
      summary: "One or more HTTP/HTTPS requests or redirect hops failed; successful evidence is preserved.",
      evidence: ["http._meta"],
      remediation: "Inspect the failed hop and retry from the expected network path.",
      scoreImpact: 0,
    } : null,
  },
  {
    id: "tls.https_unavailable",
    evaluate: ({ tls }) => tls.refused === true ? {
      id: "tls.https_unavailable", category: "tls", severity: "critical",
      title: "No HTTPS service is offered",
      summary: "Every address reachable from this inspector refused connections on port 443.",
      evidence: ["tls.refused", "tls.attempts"],
      remediation: "Serve HTTPS on port 443 with a trusted certificate for this hostname, then redirect HTTP to it.",
      scoreImpact: -100,
    } : null,
  },
  {
    id: "tls.verification",
    // Silent only when a more specific critical rule below explains the same
    // failure. CERT_HAS_EXPIRED on its own is no such explanation: OpenSSL also
    // reports it for an expired intermediate behind a perfectly valid leaf.
    evaluate: ({ tls }) => tls.authorized === false &&
      tls.hostnameValid !== false &&
      tls.notYetValid !== true &&
      tls.validityDatesValid !== false &&
      !(finiteNumber(tls.daysRemaining) && tls.daysRemaining < 0) ? {
      id: "tls.verification", category: "tls", severity: "critical",
      title: "TLS trust verification failed",
      summary: chainCertificateExpired(tls)
        ? "The host certificate itself has not expired, but another certificate in its chain has (CERT_HAS_EXPIRED)."
        : String(tls.authorizationError ?? "The certificate chain could not be verified."),
      evidence: ["tls.authorized", "tls.authorizationError", "tls.chain"],
      remediation: chainCertificateExpired(tls)
        ? "Replace the expired intermediate certificate: install the chain your CA currently publishes."
        : "Verify the certificate chain and issuer configuration.",
      scoreImpact: -30,
      } : null,
  },
  {
    id: "tls.validity_dates",
    evaluate: ({ tls }) => metaStatus(tls) !== "failed" && tls.validityDatesValid === false ? {
      // An untrusted certificate stays critical, whatever hides the reason.
      id: "tls.validity_dates", category: "tls", severity: tls.authorized === false ? "critical" : "warning",
      title: "Certificate validity dates are malformed",
      summary: "The peer certificate did not expose a coherent valid-from/valid-to window.",
      evidence: ["tls.validFrom", "tls.validTo", "tls.validityDatesValid"],
      remediation: "Serve a certificate with parseable validity dates and a valid chronological window.",
      scoreImpact: -12,
    } : null,
  },
  {
    id: "tls.hostname",
    evaluate: ({ tls }) => tls.hostnameValid === false ? {
      id: "tls.hostname", category: "tls", severity: "critical",
      title: "Certificate hostname mismatch",
      summary: String(tls.hostnameError ?? "The certificate does not match the requested hostname."),
      evidence: ["tls.hostnameValid", "tls.subjectaltname"],
      remediation: "Issue a certificate whose SANs cover the hostname.",
      scoreImpact: -25,
    } : null,
  },
  {
    id: "tls.expired",
    evaluate: ({ tls }) => tls.validityDatesValid !== false && finiteNumber(tls.daysRemaining) && tls.daysRemaining < 0 ? {
      id: "tls.expired", category: "tls", severity: "critical",
      title: "Certificate has expired",
      summary: "The certificate expired " + Math.abs(tls.daysRemaining) + " day(s) ago.",
      evidence: ["tls.daysRemaining", "tls.validTo"],
      remediation: "Renew and deploy a valid certificate immediately.",
      scoreImpact: -35,
    } : null,
  },
  {
    id: "tls.not_yet_valid",
    evaluate: ({ tls }) => tls.validityDatesValid !== false && tls.notYetValid === true ? {
      id: "tls.not_yet_valid", category: "tls", severity: "critical",
      title: "Certificate is not valid yet",
      summary: "The certificate valid-from date is in the future.",
      evidence: ["tls.validFrom", "tls.notYetValid"],
      remediation: "Deploy a certificate whose validity window includes the current time.",
      scoreImpact: -20,
    } : null,
  },
  {
    id: "tls.expiry_critical",
    evaluate: ({ tls }) => certificateExpiry(tls) === "critical" ? {
      id: "tls.expiry_critical", category: "tls", severity: "critical",
      title: "Certificate expires very soon",
      summary: "Only " + validityLeft(tls) + ".",
      evidence: ["tls.daysRemaining", "tls.validFrom", "tls.validTo"],
      remediation: "Renew and deploy the replacement certificate now.",
      scoreImpact: -15,
    } : null,
  },
  {
    id: "tls.expiry_warning",
    evaluate: ({ tls }) => certificateExpiry(tls) === "warning" ? {
      id: "tls.expiry_warning", category: "tls", severity: "warning",
      title: "Certificate expires soon",
      summary: validityLeft(tls) + ". Automatic renewal normally replaces a certificate before this point.",
      evidence: ["tls.daysRemaining", "tls.validFrom", "tls.validTo"],
      remediation: "Schedule certificate renewal.",
      scoreImpact: -8,
    } : null,
  },
  {
    id: "http.https_downgrade",
    evaluate: ({ http }) => http.httpsDowngrade === true || hasChainCode(http, "HTTPS_DOWNGRADE") ? {
      id: "http.https_downgrade", category: "http", severity: "critical",
      title: "HTTPS redirect downgrades to HTTP",
      summary: "The HTTPS redirect chain attempted to leave HTTPS; the downgraded response was not treated as a secure terminal result.",
      evidence: ["http.httpsChain[].code", "http.httpsChain[].url"],
      remediation: "Keep every redirect in the HTTPS scheme and remove the downgrade hop.",
      scoreImpact: -15,
    } : null,
  },
  {
    id: "http.redirect_loop",
    evaluate: ({ http }) => hasChainCode(http, "REDIRECT_LOOP") ? {
      id: "http.redirect_loop", category: "http", severity: "warning",
      title: "HTTPS redirect loop detected",
      summary: "The normalized redirect chain revisited a URL and was stopped safely.",
      evidence: ["http.httpsChain[].code", "http.httpsChain[].url"],
      remediation: "Remove the redirect cycle and leave one canonical HTTPS destination.",
      scoreImpact: -8,
      } : null,
  },
  {
    id: "http.redirect_blocked",
    evaluate: ({ http }) => hasBlockedRedirect(http) ? {
      id: "http.redirect_blocked", category: "http", severity: "warning",
      title: "Redirect target was blocked by policy",
      summary: "A redirect target did not satisfy the public-host, scheme or port policy; no request was made to that target.",
      evidence: ["http.httpsChain[].code", "http.httpRedirectTarget.code"],
      remediation: "Keep redirects on public hostnames and default HTTP(S) ports without credentials.",
      scoreImpact: -8,
    } : null,
  },
  {
    id: "http.redirect_limit",
    evaluate: ({ http }) => hasChainCode(http, "REDIRECT_LIMIT") ? {
      id: "http.redirect_limit", category: "http", severity: "info",
      title: "HTTPS redirect limit reached",
      summary: "The redirect chain was bounded before a terminal response was observed.",
      evidence: ["http.httpsChain[].code"],
      remediation: "Reduce redirect hops so the canonical HTTPS response is reached directly.",
      scoreImpact: 0,
    } : null,
  },
  {
    id: "http.redirect",
    evaluate: ({ http }) => plainHttpResult(http) && http.httpRedirectsToHttps === false ? {
      id: "http.redirect", category: "http", severity: "warning",
      title: "HTTP does not redirect directly to HTTPS",
      summary: "The port 80 response did not advertise a validated HTTPS redirect.",
      evidence: ["http.httpRedirectsToHttps", "http.http.location"],
      remediation: "Redirect plain HTTP requests to the HTTPS origin.",
      scoreImpact: -5,
    } : null,
  },
  {
    id: "http.terminal_client_error",
    evaluate: ({ http }) => {
      const terminal = terminalHttpsResult(http);
      const status = terminal?.status;
      return httpStatus(status) && status >= 400 && status < 500 ? {
        id: "http.terminal_client_error", category: "http", severity: "warning",
        title: "HTTPS response returned a client error",
        summary: "The terminal HTTPS response returned HTTP " + status + ".",
        evidence: ["http.httpsChain[].status"],
        remediation: "Confirm that the inspected hostname serves the intended resource and status.",
        scoreImpact: -4,
      } : null;
    },
  },
  {
    id: "http.terminal_server_error",
    evaluate: ({ http }) => {
      const terminal = terminalHttpsResult(http);
      const status = terminal?.status;
      return httpStatus(status) && status >= 500 ? {
        id: "http.terminal_server_error", category: "http", severity: "critical",
        title: "HTTPS response returned a server error",
        summary: "The terminal HTTPS response returned HTTP " + status + ".",
        evidence: ["http.httpsChain[].status"],
        remediation: "Investigate the origin service and restore a healthy HTTPS response.",
        scoreImpact: -10,
      } : null;
    },
  },
  {
    id: "http.hsts_missing",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.hsts ?? null;
      return posture?.status === "missing" ? {
        id: "http.hsts_missing", category: "http", severity: "warning",
        title: "HSTS header is missing",
        summary: "The final HTTPS response does not advertise HTTP Strict Transport Security.",
        evidence: ["http.httpsChain[].headers.strict-transport-security"],
        remediation: "Enable HSTS after confirming HTTPS is correct for the site.",
        scoreImpact: -8,
      } : null;
    },
  },
  {
    id: "http.hsts_invalid",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.hsts ?? null;
      return posture?.status === "invalid" ? {
        id: "http.hsts_invalid", category: "http", severity: "warning",
        title: "HSTS policy is invalid",
        summary: posture.reason,
        evidence: ["http.httpsChain[].headers.strict-transport-security"],
        remediation: "Publish one HSTS header with a non-negative numeric max-age.",
        scoreImpact: -6,
      } : null;
    },
  },
  {
    id: "http.hsts_disabled",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.hsts ?? null;
      return posture?.status === "disabled" ? {
        id: "http.hsts_disabled", category: "http", severity: "warning",
        title: "HSTS is disabled",
        summary: posture.reason,
        evidence: ["http.httpsChain[].headers.strict-transport-security"],
        remediation: "Use a positive HSTS max-age after confirming HTTPS coverage.",
        scoreImpact: -8,
      } : null;
    },
  },
  {
    id: "http.hsts_weak",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.hsts ?? null;
      return posture?.status === "weak" ? {
        id: "http.hsts_weak", category: "http", severity: "warning",
        title: "HSTS policy is short-lived",
        summary: posture.reason,
        evidence: ["http.httpsChain[].headers.strict-transport-security"],
        remediation: "After validating HTTPS coverage, use a long-lived HSTS max-age.",
        scoreImpact: -4,
      } : null;
    },
  },
  {
    id: "http.csp_missing",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.csp ?? null;
      return posture?.status === "missing" ? {
        id: "http.csp_missing", category: "http", severity: "warning",
        title: "Content-Security-Policy is missing",
        summary: "No CSP header was observed on the final HTTPS response.",
        evidence: ["http.httpsChain[].headers.content-security-policy"],
        remediation: "Deploy a tested CSP appropriate for the application.",
        scoreImpact: -6,
      } : null;
    },
  },
  {
    id: "http.csp_invalid",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.csp ?? null;
      return posture?.status === "invalid" ? {
        id: "http.csp_invalid", category: "http", severity: "warning",
        title: "Content-Security-Policy has no effect",
        summary: posture.reason,
        evidence: ["http.httpsChain[].headers.content-security-policy"],
        remediation: "Correct the directive names, then deploy a tested CSP appropriate for the application.",
        scoreImpact: -6,
      } : null;
    },
  },
  {
    id: "http.csp_weak",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.csp ?? null;
      return posture?.status === "weak" ? {
        id: "http.csp_weak", category: "http", severity: "warning",
        title: "Content-Security-Policy is weak",
        summary: posture.reason,
        evidence: ["http.httpsChain[].headers.content-security-policy"],
        remediation: "Replace broad sources and unsafe directives with a tested restrictive policy.",
        scoreImpact: -4,
      } : null;
    },
  },
  {
    id: "http.nosniff_missing",
    evaluate: ({ http }) => {
      const headers = terminalHeaders(http);
      const hasHeader = headers && headers["x-content-type-options"] !== null && headers["x-content-type-options"] !== undefined && headers["x-content-type-options"] !== "";
      return headers && !hasHeader ? {
        id: "http.nosniff_missing", category: "http", severity: "warning",
        title: "X-Content-Type-Options is missing",
        summary: "The final HTTPS response does not set nosniff protection.",
        evidence: ["http.httpsChain[].headers.x-content-type-options"],
        remediation: "Set X-Content-Type-Options: nosniff.",
        scoreImpact: -3,
      } : null;
    },
  },
  {
    id: "http.nosniff_invalid",
    evaluate: ({ http, headerPosture }) => {
      const headers = terminalHeaders(http);
      const value = headers?.["x-content-type-options"];
      const present = value !== null && value !== undefined && value !== "";
      return headers && present && headerPosture?.nosniff.status !== "strong" ? {
        id: "http.nosniff_invalid", category: "http", severity: "warning",
        title: "X-Content-Type-Options is invalid",
        summary: "The header is present but does not have the required nosniff value.",
        evidence: ["http.httpsChain[].headers.x-content-type-options"],
        remediation: "Set the exact value X-Content-Type-Options: nosniff.",
        scoreImpact: -3,
      } : null;
    },
  },
  {
    id: "http.referrer_policy",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.referrerPolicy ?? null;
      return posture?.status === "weak" || posture?.status === "invalid" ? {
        id: "http.referrer_policy", category: "http", severity: "warning",
        title: "Referrer-Policy needs attention",
        summary: posture.reason,
        evidence: ["http.httpsChain[].headers.referrer-policy"],
        remediation: "Use a recognized restrictive policy such as strict-origin-when-cross-origin.",
        scoreImpact: -2,
      } : null;
    },
  },
  {
    id: "http.referrer_policy_missing",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.referrerPolicy ?? null;
      return posture?.status === "missing" ? {
        id: "http.referrer_policy_missing", category: "http", severity: "warning",
        title: "Referrer-Policy is missing",
        summary: posture.reason,
        evidence: ["http.httpsChain[].headers.referrer-policy"],
        remediation: "Set a restrictive Referrer-Policy such as strict-origin-when-cross-origin.",
        scoreImpact: -2,
      } : null;
    },
  },
  {
    id: "http.frame_protection",
    evaluate: ({ headerPosture }) => {
      const posture = headerPosture?.frameProtection ?? null;
      return posture?.status === "missing" || posture?.status === "weak" || posture?.status === "invalid" ? {
        id: "http.frame_protection", category: "http", severity: "warning",
        title: "Clickjacking protection needs attention",
        summary: posture.reason,
        evidence: ["http.httpsChain[].headers.content-security-policy", "http.httpsChain[].headers.x-frame-options"],
        remediation: "Use CSP frame-ancestors or X-Frame-Options: DENY/SAMEORIGIN.",
        scoreImpact: -4,
      } : null;
    },
  },
  {
    id: "http.server_disclosure",
    evaluate: ({ http }) => {
      const headers = terminalHeaders(http);
      return headers?.server ? {
        id: "http.server_disclosure", category: "http", severity: "info",
        title: "Server identity is disclosed",
        summary: "The response exposes a Server header, which may help fingerprint the origin.",
        evidence: ["http.httpsChain[].headers.server"],
        remediation: "Remove unnecessary version detail from server identification where practical.",
        scoreImpact: 0,
      } : null;
    },
  },
  {
    id: "http.powered_by_disclosure",
    evaluate: ({ http }) => {
      const headers = terminalHeaders(http);
      return headers?.["x-powered-by"] ? {
        id: "http.powered_by_disclosure", category: "http", severity: "info",
        title: "X-Powered-By is disclosed",
        summary: "The response exposes an implementation-identifying X-Powered-By header.",
        evidence: ["http.httpsChain[].headers.x-powered-by"],
        remediation: "Remove X-Powered-By unless the disclosure is intentional.",
        scoreImpact: 0,
      } : null;
    },
  },
  {
    id: "dns.spf_missing",
    evaluate: ({ dns }) => {
      return hasMailService(dns) && !spfRecords(dns).length && !probeFailed(dns, "TXT") ? {
        id: "dns.spf_missing", category: "dns", severity: "warning",
        title: "Mail domain has no SPF record",
        summary: "MX records exist but no v=spf1 TXT record was found.",
        evidence: ["dns.mx", "dns.spf"],
        remediation: "Publish one SPF record that covers all legitimate senders.",
        scoreImpact: -4,
      } : null;
    },
  },
  {
    id: "dns.spf_multiple",
    evaluate: ({ dns }) => {
      return !isAlias(dns) && spfRecords(dns).length > 1 ? {
        id: "dns.spf_multiple", category: "dns", severity: "critical",
        title: "Multiple SPF records were found",
        summary: "Multiple v=spf1 records are invalid because receivers cannot combine them reliably.",
        evidence: ["dns.spf"],
        remediation: "Merge the mechanisms into one SPF record and remove the duplicates.",
        scoreImpact: -10,
      } : null;
    },
  },
  {
    id: "dns.spf_permissive",
    evaluate: ({ dns }) => {
      const posture = spfPosture(dns);
      return !isAlias(dns) && posture.status === "permissive" ? {
        id: "dns.spf_permissive", category: "dns", severity: "warning",
        title: "SPF authorizes every sender",
        summary: String(posture.reason ?? "The terminal +all mechanism authorizes every sender."),
        evidence: ["dns.spf", "dns.spfPosture"],
        remediation: "Replace +all with a sender policy that ends in -all after validating legitimate sources.",
        scoreImpact: -5,
      } : null;
    },
  },
  {
    id: "dns.dmarc_missing",
    evaluate: ({ dns }) => {
      return hasMailService(dns) && !dmarcRecords(dns).length && dmarcPosture(dns).status === "missing" && !probeFailed(dns, "DMARC") ? {
        id: "dns.dmarc_missing", category: "dns", severity: "warning",
        title: "Mail domain has no DMARC record",
        summary: "MX records exist but neither the host nor its organizational domain publishes a DMARC record.",
        evidence: ["dns.mx", "dns.dmarc"],
        remediation: "Publish a DMARC policy and validate legitimate senders first.",
        scoreImpact: -4,
      } : null;
    },
  },
  {
    id: "dns.dmarc_multiple",
    evaluate: ({ dns }) => {
      return dmarcRecords(dns).length > 1 ? {
        id: "dns.dmarc_multiple", category: "dns", severity: "warning",
        title: "Multiple DMARC records were found",
        summary: "Multiple DMARC records make policy selection ambiguous.",
        evidence: ["dns.dmarc"],
        remediation: "Publish one authoritative DMARC record at _dmarc.",
        scoreImpact: -6,
      } : null;
    },
  },
  {
    id: "dns.dmarc_invalid",
    evaluate: ({ dns }) => {
      return dmarcRecords(dns).length <= 1 && dmarcPosture(dns).status === "invalid" && dmarcConcernsHost(dns) ? {
        id: "dns.dmarc_invalid", category: "dns", severity: "warning",
        title: "DMARC record is invalid",
        summary: "The DMARC record is malformed or does not contain a supported p= policy." + inheritedFrom(dns),
        evidence: ["dns.dmarc", "dns.dmarcPosture"],
        remediation: "Correct the DMARC version, policy and tag syntax.",
        scoreImpact: -6,
      } : null;
    },
  },
  {
    id: "dns.dmarc_monitor",
    evaluate: ({ dns }) => {
      const posture = dmarcPosture(dns);
      return posture.status === "monitor" && dmarcConcernsHost(dns) ? {
        id: "dns.dmarc_monitor", category: "dns", severity: "info",
        title: "DMARC is not fully enforcing",
        summary: "Failing mail is not rejected or quarantined: " + String(posture.reason ?? "the policy is not enforced.") + inheritedFrom(dns),
        evidence: ["dns.dmarc", "dns.dmarcPosture"],
        remediation: "Move to quarantine or reject after validating legitimate senders.",
        scoreImpact: 0,
      } : null;
    },
  },
  {
    id: "dns.dmarc_subdomains",
    evaluate: ({ dns }) => {
      const posture = dmarcPosture(dns);
      return (posture.status === "reject" || posture.status === "quarantine") && posture.inherited !== true && posture.subdomainPolicy === "none" ? {
        id: "dns.dmarc_subdomains", category: "dns", severity: "info",
        title: "DMARC does not protect subdomains",
        summary: "The domain itself enforces p=" + String(posture.policy) + ", but sp=none leaves mail that uses any subdomain unenforced.",
        evidence: ["dns.dmarc", "dns.dmarcPosture"],
        remediation: "Remove sp=none or raise it to quarantine or reject once subdomain senders are validated.",
        scoreImpact: 0,
      } : null;
    },
  },
  {
    id: "dns.mx_invalid",
    evaluate: ({ dns }) => hasInvalidMx(dns) ? {
      id: "dns.mx_invalid", category: "dns", severity: "warning",
      title: "MX record data is malformed",
      summary: "At least one MX answer has an invalid exchange or priority value.",
      evidence: ["dns.mx"],
      remediation: "Publish valid MX records, or use a null MX with exchange '.' and priority 0 when mail is not accepted.",
      scoreImpact: -6,
    } : null,
  },
  {
    id: "tls.endpoint_invalid",
    evaluate: ({ tls }) => {
      const invalid = Array.isArray(tls.invalidEndpoints) ? tls.invalidEndpoints.map(String) : [];
      // The primary endpoint's own problems are reported by the specific rules above.
      const others = invalid.filter((entry) => !entry.startsWith(String(tls.address) + ":"));
      return others.length ? {
        id: "tls.endpoint_invalid", category: "tls", severity: "warning",
        title: "Some addresses serve an invalid certificate",
        summary: others.length + " of " + String(tls.endpointsCompared) + " checked addresses present a certificate problem: " + others.join("; ") + ".",
        evidence: ["tls.endpoints", "tls.invalidEndpoints"],
        remediation: "Deploy the same valid certificate to every address the hostname resolves to, or remove stale records.",
        scoreImpact: -15,
      } : null;
    },
  },
  {
    id: "tls.endpoint_certificates_differ",
    evaluate: ({ tls }) => tls.certificatesIdentical === false && !(Array.isArray(tls.invalidEndpoints) && tls.invalidEndpoints.length) ? {
      id: "tls.endpoint_certificates_differ", category: "tls", severity: "info",
      title: "Addresses serve different valid certificates",
      summary: "All " + String(tls.endpointsCompared) + " checked addresses present valid certificates, but not the same one. This is common for independently managed nodes.",
      evidence: ["tls.endpoints", "tls.certificatesIdentical"],
      remediation: "No action needed if each node renews independently; consider aligning certificates to simplify monitoring.",
      scoreImpact: 0,
    } : null,
  },
  {
    id: "tls.legacy_only",
    evaluate: ({ tls }) => tls.legacyOnly === true ? {
      id: "tls.legacy_only", category: "tls", severity: "critical",
      title: "Only obsolete TLS versions are offered",
      summary: "No TLS 1.2 or 1.3 handshake succeeded, but the server completed one offering only TLS 1.0/1.1"
        + (typeof tls.legacyProtocols?.protocol === "string" ? " (negotiated " + tls.legacyProtocols.protocol + ")" : "") + ". Current browsers refuse to connect.",
      evidence: ["tls.legacyOnly", "tls.legacyProtocols"],
      remediation: "Enable TLS 1.2 and 1.3 on port 443, then disable TLS 1.0 and 1.1.",
      scoreImpact: -50,
    } : null,
  },
  {
    id: "tls.legacy_protocol",
    evaluate: ({ tls }) => tls.legacyOnly !== true && isRecord(tls.legacyProtocols) && tls.legacyProtocols.status === "accepted" ? {
      id: "tls.legacy_protocol", category: "tls", severity: "warning",
      title: "Legacy TLS versions are accepted",
      summary: "The server completed a handshake offering only TLS 1.0/1.1" + (typeof tls.legacyProtocols.protocol === "string" ? " (negotiated " + tls.legacyProtocols.protocol + ")." : "."),
      evidence: ["tls.legacyProtocols"],
      remediation: "Disable TLS 1.0 and 1.1; keep TLS 1.2 and 1.3 enabled.",
      scoreImpact: -10,
    } : null,
  },
  {
    id: "tls.weak_key",
    evaluate: ({ tls }) => {
      const key = isRecord(tls.key) ? tls.key : null;
      const bits = key && finiteNumber(key.bits) ? key.bits : null;
      const weak = bits !== null && ((key?.type === "RSA" && bits < 2048) || (key?.type === "EC" && bits < 256));
      return weak ? {
        id: "tls.weak_key", category: "tls", severity: "warning",
        title: "Certificate key is too small",
        summary: "The certificate uses a " + bits + "-bit " + String(key?.type) + " key.",
        evidence: ["tls.key"],
        remediation: "Reissue the certificate with at least RSA 2048 or ECDSA P-256.",
        scoreImpact: -10,
      } : null;
    },
  },
  {
    id: "dns.spf_lookup_limit",
    evaluate: ({ dns }) => isRecord(dns.spfLookups) && dns.spfLookups.exceeded === true ? {
      id: "dns.spf_lookup_limit", category: "dns", severity: "warning",
      title: "SPF exceeds the 10 DNS lookup limit",
      summary: "Resolving the SPF record needs more than 10 DNS lookups, so receivers return a permanent error and SPF fails.",
      evidence: ["dns.spfLookups"],
      remediation: "Flatten or remove includes until the record needs at most 10 lookups.",
      scoreImpact: -6,
    } : null,
  },
  {
    id: "dns.caa_missing",
    evaluate: ({ dns }) => isRecord(dns.caa) && (dns.caa.status === "absent" || (dns.caa.status === "present" && !caaRestricts(dns))) ? {
      id: "dns.caa_missing", category: "dns", severity: "info",
      title: "No CAA policy restricts certificate issuance",
      summary: dns.caa.status === "absent"
        ? "Neither the host nor its parent domains publish CAA records, so any public CA may issue certificates for it."
        : "The CAA records at " + String(dns.caa.domain) + " contain no issue property, so any public CA may still issue certificates for this host.",
      evidence: ["dns.caa"],
      remediation: "Publish CAA issue records for the CAs you use (for example 0 issue \"letsencrypt.org\").",
      scoreImpact: 0,
    } : null,
  },
  {
    id: "dns.mta_sts_missing",
    evaluate: ({ dns }) => hasMailService(dns) && Array.isArray(dns.mtaSts) && !dns.mtaSts.length && !probeFailed(dns, "MTA-STS") ? {
      id: "dns.mta_sts_missing", category: "dns", severity: "info",
      title: "Inbound mail does not require TLS (no MTA-STS)",
      summary: "No _mta-sts TXT record was found, so sending servers may fall back to unencrypted delivery.",
      evidence: ["dns.mx", "dns.mtaSts", "dns.tlsRpt"],
      remediation: "Publish an MTA-STS policy and TXT record, and a TLS-RPT record to receive failure reports.",
      scoreImpact: 0,
    } : null,
  },
  {
    id: "http.cookie_insecure",
    evaluate: ({ http }) => {
      const cookies = terminalCookies(http);
      const insecure = cookies.filter((cookie) => cookie.secure !== true).map((cookie) => String(cookie.name));
      return insecure.length ? {
        id: "http.cookie_insecure", category: "http", severity: "warning",
        title: "Cookies are set without the Secure flag",
        summary: "The final HTTPS response sets " + insecure.length + " cookie(s) without Secure: " + insecure.join(", ") + ".",
        evidence: ["http.httpsChain[].cookies"],
        remediation: "Add the Secure attribute to every cookie served over HTTPS.",
        scoreImpact: -3,
      } : null;
    },
  },
  {
    id: "http.cookie_flags",
    evaluate: ({ http }) => {
      const cookies = terminalCookies(http);
      const loose = cookies.filter((cookie) => cookie.httpOnly !== true || !cookie.sameSite).map((cookie) => String(cookie.name));
      return loose.length ? {
        id: "http.cookie_flags", category: "http", severity: "info",
        title: "Some cookies lack HttpOnly or SameSite",
        summary: loose.join(", ") + " " + (loose.length === 1 ? "lacks" : "lack") + " HttpOnly and/or SameSite. That is fine for cookies scripts must read, but session cookies should set both.",
        evidence: ["http.httpsChain[].cookies"],
        remediation: "Set HttpOnly and SameSite=Lax (or Strict) on session and authentication cookies.",
        scoreImpact: 0,
      } : null;
    },
  },
  {
    id: "dns.dnssec_unsigned",
    evaluate: ({ dns }) => isZoneApex(dns) && dns.dnssec?.status === "unsigned" ? {
      id: "dns.dnssec_unsigned", category: "dns", severity: "info",
      title: "Zone is not DNSSEC-signed",
      summary: "The parent zone publishes no DS record for this zone, so resolvers cannot detect forged DNS answers for it.",
      evidence: ["dns.dnssec", "dns.ns"],
      remediation: "Enable DNSSEC signing at your DNS provider and publish the DS record at your registrar.",
      scoreImpact: 0,
    } : null,
  },
  {
    id: "tls.ipv6_refused",
    evaluate: ({ tls }) => {
      const refused = (tls.endpoints ?? []).filter((endpoint) => endpoint && "error" in endpoint && endpoint.code === "ECONNREFUSED" && String(endpoint.address).includes(":")).map((endpoint) => String(endpoint?.address));
      const observedIpv4 = (tls.endpoints ?? []).some((endpoint) => "valid" in endpoint && !endpoint.address.includes(":"));
      return metaStatus(tls) !== "failed" && observedIpv4 && refused.length ? {
        id: "tls.ipv6_refused", category: "tls", severity: "info",
        title: "Published IPv6 address refuses HTTPS",
        summary: "IPv4 serves HTTPS, but " + refused.join(", ") + " actively refused port 443. IPv6-only and IPv6-preferring clients may fail to connect.",
        evidence: ["tls.endpoints"],
        remediation: "Serve HTTPS on every published AAAA address, or remove the AAAA record.",
        scoreImpact: 0,
      } : null;
    },
  },
  // Positive findings: observed controls that are in good shape. They never
  // change the score; they make the report explain what is already right.
  {
    id: "tls.trusted",
    evaluate: ({ tls }) => metaStatus(tls) !== "failed" && tls.authorized === true && tls.hostnameValid === true && tls.validityDatesValid !== false && tls.notYetValid !== true
      && certificateExpiry(tls) === "ok" ? {
      id: "tls.trusted", category: "tls", severity: "good",
      title: "Certificate is trusted and valid",
      summary: "The primary endpoint’s chain verifies, its certificate matches the hostname and " + tls.daysRemaining + " days of validity remain" + (typeof tls.protocol === "string" ? " (" + tls.protocol + ")." : "."),
      evidence: ["tls.authorized", "tls.hostnameValid", "tls.daysRemaining"],
      scoreImpact: 0,
    } : null,
  },
  {
    id: "http.https_redirect",
    evaluate: ({ http }) => plainHttpResult(http) && http.httpRedirectsToHttps === true ? {
      id: "http.https_redirect", category: "http", severity: "good",
      title: "HTTP redirects to HTTPS",
      summary: "The port 80 response advertises a validated redirect to an HTTPS origin.",
      evidence: ["http.httpRedirectsToHttps", "http.httpRedirectTarget"],
      scoreImpact: 0,
    } : null,
  },
  {
    id: "http.hsts_strong",
    evaluate: ({ headerPosture }) => headerPosture?.hsts.status === "strong" ? {
      id: "http.hsts_strong", category: "http", severity: "good",
      title: headerPosture.hsts.includeSubDomains && headerPosture.hsts.preload ? "HSTS is strong and preload-ready" : "HSTS is strong",
      summary: "max-age=" + headerPosture.hsts.maxAge + (headerPosture.hsts.includeSubDomains ? "; includeSubDomains" : "") + (headerPosture.hsts.preload ? "; preload" : "")
        + (headerPosture.hsts.includeSubDomains && headerPosture.hsts.preload ? ". The policy meets the header requirements of the browser preload list." : "."),
      evidence: ["http.httpsChain[].headers.strict-transport-security"],
      scoreImpact: 0,
    } : null,
  },
  {
    id: "tls.modern_transport",
    evaluate: ({ tls }) => tls.protocol === "TLSv1.3" && isRecord(tls.legacyProtocols) && tls.legacyProtocols.status === "not-accepted" ? {
      id: "tls.modern_transport", category: "tls", severity: "good",
      title: "Modern TLS only",
      summary: "TLS 1.3 was negotiated and a TLS 1.0/1.1-only handshake was not accepted" + (tls.alpn === "h2" ? "; HTTP/2 is offered via ALPN." : "."),
      evidence: ["tls.protocol", "tls.legacyProtocols", "tls.alpn"],
      scoreImpact: 0,
    } : null,
  },
  {
    id: "dns.dnssec_signed",
    evaluate: ({ dns }) => isZoneApex(dns) && dns.dnssec?.status === "signed" ? {
      id: "dns.dnssec_signed", category: "dns", severity: "good",
      title: "Zone is DNSSEC-signed",
      summary: "The parent publishes " + dns.dnssec.dsRecords + " DS record(s)" + (dns.dnssec.validated ? " and the resolver validated the chain." : "; the resolver did not report validation."),
      evidence: ["dns.dnssec"],
      scoreImpact: 0,
    } : null,
  },
  {
    id: "dns.caa_present",
    evaluate: ({ dns }) => caaRestricts(dns) ? {
      id: "dns.caa_present", category: "dns", severity: "good",
      title: "CAA restricts certificate issuance",
      summary: (caaIssuers(dns).length ? "Only " + caaIssuers(dns).join(", ") + " may issue certificates" : "No public CA may issue certificates") + " (policy published at " + String(dns.caa?.domain) + ").",
      evidence: ["dns.caa"],
      scoreImpact: 0,
    } : null,
  },
  {
    id: "http.csp_strong",
    evaluate: ({ headerPosture }) => headerPosture?.csp.status === "strong" ? {
      id: "http.csp_strong", category: "http", severity: "good",
      title: "Content-Security-Policy is restrictive",
      summary: headerPosture.csp.reason,
      evidence: ["http.httpsChain[].headers.content-security-policy"],
      scoreImpact: 0,
    } : null,
  },
  {
    id: "dns.mail_auth_enforced",
    evaluate: ({ dns }) => {
      const spf = spfPosture(dns);
      const dmarc = dmarcPosture(dns).status;
      return hasMailService(dns) && (spf.status === "hardfail" || spf.status === "softfail") && (dmarc === "reject" || dmarc === "quarantine") ? {
        id: "dns.mail_auth_enforced", category: "dns", severity: "good",
        title: "Mail authentication is enforced",
        summary: "SPF ends in " + spf.allQualifier + "all and DMARC enforces " + String(dmarc) + "." + inheritedFrom(dns),
        evidence: ["dns.spfPosture", "dns.dmarcPosture"],
        scoreImpact: 0,
      } : null;
    },
  },
  {
    id: "dns.no_mail_spoofing",
    evaluate: ({ dns }) => {
      // Only at a zone apex: the advice concerns a domain, not each of its hosts.
      if (!isZoneApex(dns) || hasMailService(dns) || probeFailed(dns, "MX") || probeFailed(dns, "TXT") || probeFailed(dns, "DMARC")) return null;
      const dmarc = dmarcPosture(dns);
      const protectedDomain = spfPosture(dns).status === "hardfail" && dmarc.status === "reject" && (dmarc.subdomainPolicy ?? "reject") === "reject";
      return {
        id: "dns.no_mail_spoofing", category: "dns", severity: protectedDomain ? "good" : "info",
        title: protectedDomain ? "Non-mail domain rejects spoofed mail" : "Non-mail domain can still be spoofed",
        summary: protectedDomain
          ? "The domain sends no mail and publishes SPF -all with DMARC p=reject, so forged messages are rejected."
          : "The domain has no mail service but does not publish both SPF -all and DMARC p=reject, so receivers cannot reject forged messages using it.",
        evidence: ["dns.mx", "dns.spfPosture", "dns.dmarcPosture"],
        ...(protectedDomain ? {} : { remediation: "Publish \"v=spf1 -all\", a DMARC record with p=reject and, optionally, a null MX (\"0 .\")." }),
        scoreImpact: 0,
      };
    },
  },
];

const severityRank: Record<Finding["severity"], number> = { critical: 0, warning: 1, info: 2, good: 3 };

export function evaluateDiagnostics(
  dns: DnsEvidence,
  tls: TlsEvidence,
  http: HttpEvidence,
): Finding[] {
  const headers = terminalHeaders(http);
  const context: Context = { dns, tls, http, headerPosture: headers ? analyzeHeaders(headers) : null };
  return DIAGNOSTIC_RULES
    .map((rule) => rule.evaluate(context))
    .filter((value): value is Finding => Boolean(value))
    .sort((left, right) => severityRank[left.severity] - severityRank[right.severity] || left.scoreImpact - right.scoreImpact || left.id.localeCompare(right.id));
}
