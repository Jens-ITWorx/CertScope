"use client";

import { useEffect, useState } from "react";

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
  return <section className={"inspection-progress" + (compact ? " compact" : "")}>
    <div className="progress-copy">
      <div role="status"><strong>Inspecting DNS, TLS and HTTP posture…</strong> <code>{host}</code></div>
      <p role="timer">{Math.floor(elapsed / 1_000)} s elapsed</p>
    </div>
    <button type="button" className="secondary-btn progress-cancel" onClick={onCancel}>Cancel</button>
  </section>;
}
