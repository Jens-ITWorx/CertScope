import { describe, expect, it } from "vitest";
import { demoInspection } from "./demo";
import { evaluateDiagnostics } from "./diagnostics";
import { score } from "./score";
import { summarizeDmarc, summarizeSpf } from "./dns";

describe("deterministic demo fixture", () => {
  it("shows exactly the findings and score the real rules produce for its evidence", () => {
    const findings = evaluateDiagnostics(demoInspection.dns, demoInspection.tls, demoInspection.http);
    expect(demoInspection.findings).toEqual(findings);
    expect(demoInspection.score).toEqual(score(findings));
    expect(demoInspection.dns.spfPosture).toEqual(summarizeSpf(demoInspection.dns.spf as string[]));
    expect(demoInspection.dns.dmarcPosture).toEqual(summarizeDmarc(demoInspection.dns.dmarc as string[], { domain: demoInspection.host, inherited: false }));
  });
});
