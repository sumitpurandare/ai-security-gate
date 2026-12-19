const test = require("node:test");
const assert = require("node:assert/strict");
const { parseReport } = require("../out/findings");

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
