"use client";

import { useEffect, useState } from "react";
import { InspectionFlow } from "./inspection-flow";

export function InspectionProgress({ host, startedAt, onCancel, compact = false }: {
  host: string;
  startedAt: number;
  onCancel: () => void;
  compact?: boolean;
}) {
  const [now, setNow] = useState(startedAt);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(timer);
  }, []);
  const elapsed = Math.max(0, now - startedAt);
  return <section className={"inspection-progress" + (compact ? " compact" : "")} aria-label="Inspection in progress">
    <span className="live-dot" aria-hidden="true" />
    <div className="progress-copy">
      <div role="status"><strong>Inspecting DNS, TLS and HTTP posture…</strong> <code>{host}</code></div>
      <p><span role="timer">{Math.floor(elapsed / 1_000)} s elapsed</span><span className="progress-note">, collectors report together when the inspection finishes</span></p>
    </div>
    {!compact && <InspectionFlow active label="Inspection steps" />}
    <button type="button" className="ghost-button progress-cancel" onClick={onCancel}>Cancel</button>
  </section>;
}
