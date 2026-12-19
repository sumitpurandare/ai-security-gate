export interface AisgFinding {
  rule_id: string;
  severity: "high" | "medium" | "low" | string;
  confidence?: string;
  path: string;
  line: number;
  message: string;
  recommendation?: string;
  policy_action?: string;
}

export interface AisgJsonReport {
  version?: string;
  findings?: AisgFinding[];
}

export function parseReport(output: string): AisgFinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(output);
  } catch {
    throw new Error("AISG did not return valid JSON. Check the installed CLI version and Output panel.");
  }
  if (!parsed || typeof parsed !== "object" || !Array.isArray((parsed as AisgJsonReport).findings)) {
    throw new Error("AISG JSON report is missing its findings array.");
  }
  return (parsed as AisgJsonReport).findings.filter((item) =>
    item && typeof item.path === "string" && typeof item.rule_id === "string" &&
    typeof item.message === "string" && Number.isFinite(item.line)
  );
}
