const test = require("node:test");
const assert = require("node:assert/strict");
const { parseReport, parseScanReport } = require("../out/findings");

test("parses a valid AISG JSON report", () => {
  const report = { version: "0.1.0", findings: [{
    rule_id: "AISG-TEST", severity: "high", confidence: "medium",
    path: "agent.py", line: 12, message: "Unsafe execution",
    recommendation: "Use an allowlist.", policy_action: "warn"
  }] };
  assert.deepEqual(parseReport(JSON.stringify(report)), report.findings);
});

test("accepts an empty findings array", () => {
  assert.deepEqual(parseReport(JSON.stringify({ findings: [] })), []);
});

test("rejects invalid JSON", () => {
  assert.throws(() => parseReport("{"), /valid JSON/);
});

test("rejects a report without findings array", () => {
  assert.throws(() => parseReport(JSON.stringify({ version: "0.1.0" })), /findings array/);
});

test("filters malformed finding records without crashing", () => {
  const report = { findings: [
    null,
    { rule_id: "BAD", severity: "high", path: "a.py", line: 0, message: "bad" },
    { rule_id: "GOOD", severity: "medium", path: "b.py", line: 2, message: "valid" }
  ] };
  assert.deepEqual(parseReport(JSON.stringify(report)).map((item) => item.rule_id), ["GOOD"]);
});



test("parses scan diagnostics while preserving valid findings", () => {
  const report = {
    findings: [{
      rule_id: "AISG-TEST", severity: "medium", path: "agent.py",
      line: 4, message: "Example finding"
    }],
    diagnostics: [{
      code: "AISG-CONFIG-PARSE-ERROR", severity: "error",
      path: "broken.yaml", message: "Unable to parse YAML."
    }],
    summary: {
      scanned_files: 2, unsupported_files: 1, skipped_files: 1, error_count: 1
    }
  };
  const parsed = parseScanReport(JSON.stringify(report));
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.diagnostics[0].code, "AISG-CONFIG-PARSE-ERROR");
  assert.equal(parsed.summary.error_count, 1);
});

test("supports older JSON reports without diagnostics", () => {
  const parsed = parseScanReport(JSON.stringify({ findings: [] }));
  assert.deepEqual(parsed.findings, []);
  assert.deepEqual(parsed.diagnostics, []);
});
