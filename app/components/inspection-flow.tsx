/**
 * The real order of one inspection, as implemented in lib/inspect/inspect.ts:
 * normalize the name, resolve and validate addresses with DNS, then probe TLS
 * and HTTP in parallel, derive findings and score them. While a request runs
 * the whole line breathes: the API answers once, so no step is shown as done
 * before the report arrives.
 */
const STEPS = [
  { id: "host", label: "Hostname", detail: "Normalized; URLs reduced to their name" },
  { id: "dns", label: "DNS", detail: "Records resolved; every address validated as public" },
  { id: "probe", label: "TLS and HTTP", detail: "Probed in parallel against validated addresses" },
  { id: "findings", label: "Findings", detail: "Deterministic rules with evidence pointers" },
  { id: "score", label: "Score", detail: "Category deductions, equal-weighted average, caps" },
] as const;

export function InspectionFlow({ active = false, label = "How one inspection runs" }: { active?: boolean; label?: string }) {
  return <ol className={"inspection-flow" + (active ? " active" : "")} aria-label={label}>
    {STEPS.map((step, index) => <li key={step.id} style={{ "--step": index } as React.CSSProperties}>
      <span className="flow-label">{step.label}</span>
      <span className="sr-only">{step.detail}</span>
    </li>)}
  </ol>;
}
