import { NextRequest, NextResponse } from "next/server";
import { checkRateLimit, clientKeyFromHeaders, RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_MS, tryAcquireInspection } from "@/lib/inspect/admission";
import { InspectionAbortedError } from "@/lib/inspect/deadline";
import { inspectionLogLine, recordInspection, recordOutcome, type InspectionOutcome } from "@/lib/inspect/metrics";
import { inspectHost } from "@/lib/inspect/inspect";
import { InspectionInputError, InspectionPolicyError, InspectionResolutionError } from "@/lib/inspect/policy";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function jsonError(error: string, status: number, headers: Record<string, string> = {}) {
  return NextResponse.json({ error }, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

/** IETF RateLimit header fields (draft-ietf-httpapi-ratelimit-headers). */
function rateLimitHeaders(remaining: number, resetSeconds: number) {
  return {
    "RateLimit-Policy": `${RATE_LIMIT_MAX_REQUESTS};w=${RATE_LIMIT_WINDOW_MS / 1_000}`,
    "RateLimit": `limit=${RATE_LIMIT_MAX_REQUESTS}, remaining=${remaining}, reset=${resetSeconds}`,
  };
}

export function classifyInspectionError(error: unknown) {
  if (error instanceof InspectionAbortedError) return { status: 499, message: error.message };
  if (error instanceof InspectionInputError || error instanceof InspectionPolicyError) return { status: 400, message: error.message };
  if (error instanceof InspectionResolutionError) return { status: 422, message: error.message };
  return { status: 500, message: "Inspection service is temporarily unavailable. Try again shortly." };
}

/**
 * Browsers label every request with Sec-Fetch-Site. Refusing cross-site and
 * same-site (sibling subdomain) requests stops other pages from making their
 * visitors trigger outbound probes or drain the shared fair-use budget.
 * Non-browser clients send no such header and remain usable.
 */
export function isCrossSiteBrowserRequest(headers: { get(name: string): string | null }) {
  const site = headers.get("sec-fetch-site")?.toLowerCase();
  return site !== undefined && site !== "same-origin" && site !== "none";
}

/**
 * Without this, Next.js answers HEAD by running GET: a full outbound inspection
 * whose report is thrown away, at the cost of an inspection slot and budget.
 */
export function HEAD() {
  return new Response(null, { status: 405, headers: { Allow: "GET", "Cache-Control": "no-store" } });
}

export async function GET(request: NextRequest) {
  if (isCrossSiteBrowserRequest(request.headers)) {
    recordOutcome("cross_site");
    return jsonError("Cross-site inspection requests are not allowed.", 403);
  }
  const host = request.nextUrl.searchParams.get("host") ?? "";
  const rate = checkRateLimit(clientKeyFromHeaders(request.headers));
  if (!rate.allowed) recordOutcome("rate_limited");
  if (!rate.allowed) return jsonError("Request rate limit reached. Try again shortly.", 429, { "Retry-After": String(rate.retryAfterSeconds), ...rateLimitHeaders(0, rate.retryAfterSeconds) });
  const release = tryAcquireInspection();
  if (!release) {
    recordOutcome("capacity");
    return jsonError("Inspection capacity is temporarily full. Try again shortly.", 429, { "Retry-After": "1" });
  }

  try {
    const started = Date.now();
    const result = await inspectHost(host, { signal: request.signal });
    const durationMs = Date.now() - started;
    recordInspection(result, durationMs);
    console.info(inspectionLogLine(result, durationMs));
    return NextResponse.json(result, { headers: { "Cache-Control": "no-store", ...rateLimitHeaders(rate.remaining, RATE_LIMIT_WINDOW_MS / 1_000) } });
  } catch (error) {
    const classified = classifyInspectionError(error);
    const outcome: InspectionOutcome = classified.status === 499 ? "aborted" : classified.status === 400 ? "input_error" : classified.status === 422 ? "resolution_error" : "error";
    recordOutcome(outcome);
    if (classified.status === 500) console.error("inspection_unexpected_error", {
      name: error instanceof Error ? error.name : "UnknownError",
      code: typeof error === "object" && error !== null && "code" in error ? String((error as { code?: unknown }).code ?? "") : "",
    });
    return jsonError(classified.message, classified.status);
  } finally {
    release();
  }
}
