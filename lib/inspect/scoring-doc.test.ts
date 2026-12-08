import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DIAGNOSTIC_RULES } from "./diagnostics";

describe("docs/SCORING.md", () => {
  it("documents every diagnostic rule", () => {
    const doc = readFileSync(new URL("../../docs/SCORING.md", import.meta.url), "utf8");
    const missing = DIAGNOSTIC_RULES.map((rule) => rule.id).filter((id) => !doc.includes("`" + id + "`"));
    expect(missing).toEqual([]);
  });
});
