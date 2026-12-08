import { spawnSync } from "node:child_process";

// Full dependency audit gate. The temporary GHSA-vfj7-8cjw-p6xm exception was
// removed on 2026-11-20 once eslint-config-next 16.4.6 no longer pulled in the
// affected braces release; any finding at moderate or above now fails CI.
// A future exception must be added here deliberately, with a reviewed record
// in SECURITY.md, rather than by weakening the audit level.

function fail(message) {
  console.error(`Dependency audit failed: ${message}`);
  process.exit(1);
}

const npmCommand = process.platform === "win32" ? "npm.cmd" : "npm";
const audit = spawnSync(
  npmCommand,
  ["audit", "--audit-level=moderate", "--json"],
  {
    encoding: "utf8",
    maxBuffer: 8 * 1024 * 1024,
    shell: process.platform === "win32",
    windowsHide: true,
  },
);

if (audit.error) fail(`npm audit could not start: ${audit.error.name}`);
if (audit.status !== 0 && audit.status !== 1) fail(`npm audit returned unexpected exit code ${audit.status}`);

let report;
try {
  report = JSON.parse(audit.stdout);
} catch {
  fail("npm audit returned invalid JSON");
}

if (report.auditReportVersion !== 2 || typeof report.vulnerabilities !== "object") {
  fail("npm audit report schema changed");
}

const findings = Object.entries(report.vulnerabilities);
if (audit.status !== 0 || findings.length) {
  for (const [name, item] of findings) console.error(`- ${name}: ${item?.severity ?? "unknown"}`);
  fail(`${findings.length} vulnerable package(s) reported`);
}

console.log("Full dependency audit is clean.");
