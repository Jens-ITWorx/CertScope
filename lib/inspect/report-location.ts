import { hostFromUserInput } from "./host-input";

/**
 * The address bar is the source of truth for which report is shown, so reports
 * can be bookmarked, shared and navigated with back/forward. Only the hostname
 * is ever placed in the URL; results themselves are never persisted.
 */
export type ReportLocation = { kind: "none" } | { kind: "demo" } | { kind: "host"; host: string };

export function readReportLocation(search: string): ReportLocation {
  const params = new URLSearchParams(search);
  if (params.has("demo")) return { kind: "demo" };
  const host = hostFromUserInput(params.get("host") ?? "");
  return host ? { kind: "host", host } : { kind: "none" };
}

export function reportPath(location: ReportLocation) {
  if (location.kind === "demo") return "/?demo";
  if (location.kind === "host") return "/?host=" + encodeURIComponent(location.host);
  return "/";
}
