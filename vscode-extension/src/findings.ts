export interface AisgFinding {
  rule_id: string;
  severity: string;
  confidence?: string;
  path: string;
  line: number;
  message: string;
  recommendation?: string;
  policy_action?: string;
}

export interface AisgJsonReport {
  version?: string;
  findings?: unknown;
}

export function parseReport(output: string): AisgFinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(output);
  } catch {
    throw new Error("AISG did not return valid JSON. Check the installed CLI version and Output panel.");
  }

  if (!parsed || typeof parsed !== "object" || !("findings" in parsed)) {
    throw new Error("AISG JSON report is missing its findings array.");
  }

  const findings: unknown = (parsed as AisgJsonReport).findings;
  if (!Array.isArray(findings)) {
    throw new Error("AISG JSON report is missing its findings array.");
  }

  return findings.filter(isAisgFinding);
}

function isAisgFinding(item: unknown): item is AisgFinding {
  if (!item || typeof item !== "object") return false;
  const finding = item as Record<string, unknown>;
  return typeof finding.rule_id === "string" &&
    typeof finding.severity === "string" &&
    typeof finding.path === "string" &&
    typeof finding.line === "number" &&
    Number.isInteger(finding.line) &&
    finding.line >= 1 &&
    typeof finding.message === "string" &&
    (finding.recommendation === undefined || typeof finding.recommendation === "string") &&
    (finding.confidence === undefined || typeof finding.confidence === "string") &&
    (finding.policy_action === undefined || typeof finding.policy_action === "string");
}
