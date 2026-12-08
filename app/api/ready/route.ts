import { NextResponse } from "next/server";
import { createResolver } from "@/lib/inspect/dns";
import { createDeadline, withDeadline } from "@/lib/inspect/deadline";
import { CERTSCOPE_REVISION, CERTSCOPE_VERSION } from "@/lib/version";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const READY_TIMEOUT_MS = 2_000;

/**
 * Readiness: can this instance actually inspect? It resolves one fixed public
 * name through the same resolver configuration the collectors use. Kept out of
 * the container healthcheck (`/api/health` stays a side-effect-free liveness
 * check) so a resolver hiccup never restarts the container; monitoring can
 * poll this endpoint instead.
 */
export async function GET() {
  const probe = process.env.CERTSCOPE_READY_PROBE_HOST || "example.com";
  const resolver = createResolver();
  const started = Date.now();
  try {
    const addresses = await withDeadline(resolver.resolve4(probe), createDeadline(READY_TIMEOUT_MS), () => resolver.cancel(), "DNS readiness probe timed out.");
    if (addresses.length === 0) throw Object.assign(new Error("Empty DNS answer"), { code: "ENODATA" });
    return NextResponse.json(
      { status: "ready", version: CERTSCOPE_VERSION, revision: CERTSCOPE_REVISION, dns: { probe, ok: true, ms: Date.now() - started } },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch (error) {
    const code = typeof error === "object" && error !== null && "code" in error ? String((error as { code?: unknown }).code ?? "") : "";
    return NextResponse.json(
      { status: "degraded", version: CERTSCOPE_VERSION, revision: CERTSCOPE_REVISION, dns: { probe, ok: false, ms: Date.now() - started, code: code || "ERROR" } },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  } finally {
    resolver.cancel();
  }
}
