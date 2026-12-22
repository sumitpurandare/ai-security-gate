import * as vscode from "vscode";
import { AisgFinding } from "./findings";

type FindingNode = {
  label: string;
  finding?: AisgFinding;
  severity?: string;
  count?: number;
};

export class FindingsView implements vscode.TreeDataProvider<FindingNode> {
  private findings: AisgFinding[] = [];
  private readonly changed = new vscode.EventEmitter<FindingNode | undefined>();
  readonly onDidChangeTreeData = this.changed.event;

  setFindings(findings: AisgFinding[]): void {
    this.findings = findings;
    this.changed.fire(undefined);
  }

  getTreeItem(node: FindingNode): vscode.TreeItem {
    if (node.finding) {
      const f = node.finding;
      const item = new vscode.TreeItem(
        `${f.rule_id}: ${f.message}`,
        vscode.TreeItemCollapsibleState.None
      );
      item.description = `${f.path}:${f.line} · ${f.confidence ?? "unknown"} confidence · ${f.policy_action ?? "no action"}`;
      item.tooltip = [
        f.message,
        `Severity: ${f.severity}`,
        `Confidence: ${f.confidence ?? "unknown"}`,
        `Policy action: ${f.policy_action ?? "not specified"}`,
        f.recommendation ? `Remediation: ${f.recommendation}` : ""
      ].filter(Boolean).join("\n");
      item.command = {
        command: "vscode.open",
        title: "Open finding",
        arguments: [
          vscode.Uri.file(f.path),
          { selection: new vscode.Range(
            new vscode.Position(Math.max(0, f.line - 1), 0),
            new vscode.Position(Math.max(0, f.line - 1), 0)
          )}
        ]
      };
      item.iconPath = new vscode.ThemeIcon(
        f.severity.toLowerCase() === "critical" || f.severity.toLowerCase() === "high"
          ? "error"
          : f.severity.toLowerCase() === "medium" ? "warning" : "info"
      );
      return item;
    }

    const item = new vscode.TreeItem(
      `${node.label} (${node.count ?? 0})`,
      vscode.TreeItemCollapsibleState.Expanded
    );
    item.iconPath = new vscode.ThemeIcon(
      node.severity === "high" || node.severity === "critical"
        ? "error"
        : node.severity === "medium" ? "warning" : "info"
    );
    return item;
  }

  getChildren(node?: FindingNode): FindingNode[] {
    if (node?.severity) {
      return this.findings
        .filter(f => f.severity.toLowerCase() === node.severity)
        .map(f => ({ label: f.rule_id, finding: f }));
    }

    if (node) return [];

    const severities = ["critical", "high", "medium", "low"];
    return severities.map(severity => ({
      label: severity.toUpperCase(),
      severity,
      count: this.findings.filter(f => f.severity.toLowerCase() === severity).length
    })).filter(group => (group.count ?? 0) > 0);
  }
}
