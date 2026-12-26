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

export interface AisgScanDiagnostic {
  code: string;
  severity: string;
  path: string;
  message: string;
}

export interface AisgScanReport {
  findings: AisgFinding[];
  diagnostics: AisgScanDiagnostic[];
  summary?: {
    scanned_files?: number;
    unsupported_files?: number;
    skipped_files?: number;
    error_count?: number;
  };
}

export interface AisgJsonReport {
  version?: string;
  findings?: unknown;
  diagnostics?: unknown;
  summary?: unknown;
}

export function parseScanReport(output: string): AisgScanReport {
  let parsed: unknown;
  try {
    parsed = JSON.parse(output);
  } catch {
    throw new Error("AISG did not return valid JSON. Check the installed CLI version and Output panel.");
  }

  if (!parsed || typeof parsed !== "object" || !("findings" in parsed)) {
    throw new Error("AISG JSON report is missing its findings array.");
  }

  const report = parsed as AisgJsonReport;
  if (!Array.isArray(report.findings)) {
    throw new Error("AISG JSON report is missing its findings array.");
  }

  const diagnostics = Array.isArray(report.diagnostics)
    ? report.diagnostics.filter(isAisgScanDiagnostic)
    : [];
  const summary = isSummary(report.summary) ? report.summary : undefined;

  return {
    findings: report.findings.filter(isAisgFinding),
    diagnostics,
    summary,
  };
}

/** Backward-compatible findings-only parser used by existing extension clients/tests. */
export function parseReport(output: string): AisgFinding[] {
  return parseScanReport(output).findings;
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

function isAisgScanDiagnostic(item: unknown): item is AisgScanDiagnostic {
  if (!item || typeof item !== "object") return false;
  const diagnostic = item as Record<string, unknown>;
  return typeof diagnostic.code === "string" &&
    typeof diagnostic.severity === "string" &&
    typeof diagnostic.path === "string" &&
    typeof diagnostic.message === "string";
}

function isSummary(value: unknown): value is NonNullable<AisgScanReport["summary"]> {
  if (!value || typeof value !== "object") return false;
  const summary = value as Record<string, unknown>;
  return ["scanned_files", "unsupported_files", "skipped_files", "error_count"].every((key) => {
    const current = summary[key];
    return current === undefined ||
      (typeof current === "number" && Number.isInteger(current) && current >= 0);
  });
}
