import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DNS_EVIDENCE_FIELDS, HTTP_EVIDENCE_FIELDS, TLS_EVIDENCE_FIELDS } from "./evidence";

describe("evidence pointers", () => {
  it("every pointer in every rule names a real evidence field", () => {
    const source = readFileSync(new URL("./diagnostics.ts", import.meta.url), "utf8");
    const pointers = [...source.matchAll(/evidence: \[([^\]]*)\]/g)].flatMap((match) => [...match[1].matchAll(/"([^"]+)"/g)].map((pointer) => pointer[1]));
    expect(pointers.length).toBeGreaterThan(40);
    const fields: Record<string, readonly string[]> = { dns: DNS_EVIDENCE_FIELDS, tls: TLS_EVIDENCE_FIELDS, http: HTTP_EVIDENCE_FIELDS };
    const invalid = pointers.filter((pointer) => {
      const [collector, field] = pointer.split(".");
      return !fields[collector]?.includes(field.replace(/\[\]$/, ""));
    });
    expect(invalid).toEqual([]);
  });
});
