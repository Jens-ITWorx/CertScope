import { describe, expect, it } from "vitest";
import { demoInspection } from "./demo";
import { inspectionToMarkdown } from "./report";

describe("report export", () => {
  it("exports the health score, findings and normalized evidence", () => {
    const report = inspectionToMarkdown(demoInspection);
    expect(report).toContain("# CertScope report — portfolio-demo.invalid");
    expect(report).toContain("Overall health: 98/100");
    expect(report).toContain("Score formula: equal-weighted average");
    expect(report).toContain("Completeness: complete (3/3 collectors complete)");
    expect(report).toContain("- DNS: ok");
    expect(report).toContain("Content-Security-Policy is missing");
    expect(report).toContain("## DNS evidence");
    expect(report).toContain("## TLS evidence");
    expect(report).toContain("## HTTP evidence");
  });

  it("marks partial scores as provisional and withholds scores for failed collectors", () => {
    const report = inspectionToMarkdown({
      ...demoInspection,
      completeness: {
        status: "partial", complete: 1, total: 3,
        collectors: { dns: "ok", tls: "failed", http: "partial" },
        issues: ["TLS handshake timed out."],
      },
    });
    expect(report).toContain("Overall health: 98/100 (provisional)");
    expect(report).toMatch(/^- DNS: 100\/100$/m);
    expect(report).toMatch(/^- TLS: Unavailable$/m);
    expect(report).toContain("HTTP: 94/100 (provisional)");
    expect(report).toContain("TLS handshake timed out.");
  });

  it("exports the evidence without health grades when every collector fails", () => {
    const report = inspectionToMarkdown({
      ...demoInspection,
      completeness: {
        status: "failed", complete: 0, total: 3,
        collectors: { dns: "failed", tls: "failed", http: "failed" },
        issues: ["Collection timed out."],
      },
      dns: {}, tls: {}, http: {}, findings: [],
    });
    for (const label of ["Overall health", "DNS", "TLS", "HTTP"]) {
      expect(report).toContain("- " + label + ": Unavailable");
    }
    expect(report).not.toContain("/100");
    expect(report).toContain("## HTTP evidence");
    expect(report).toContain("Collection timed out.");
  });

  it("escapes finding text and keeps JSON evidence fences safe", () => {
    const report = inspectionToMarkdown({
      ...demoInspection,
      findings: [{
        ...demoInspection.findings[0],
        title: "Injected *title* [value]",
        summary: "line one\nline two",
      }],
      // An unexpected field must still be escaped in the export.
      http: { ...demoInspection.http, injected: "```\nnot a markdown fence" } as typeof demoInspection.http,
    });

    expect(report).toContain("### Injected \\*title\\* \\[value\\]");
    expect(report).toContain("- Summary: line one line two");
    expect(report).toContain("injected");
    expect(report.match(/^`{3,}(json)?$/gm)?.length).toBe(6);
  });
});
