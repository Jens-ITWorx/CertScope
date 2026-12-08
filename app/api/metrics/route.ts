import { prometheusText } from "@/lib/inspect/metrics";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Prometheus text exposition of process-local, target-free counters. */
export function GET() {
  return new Response(prometheusText(), {
    headers: { "Content-Type": "text/plain; version=0.0.4; charset=utf-8", "Cache-Control": "no-store" },
  });
}
