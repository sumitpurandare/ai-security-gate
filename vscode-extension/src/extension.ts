import * as vscode from "vscode";
import { spawn } from "node:child_process";
import * as path from "node:path";
import { AisgFinding, parseReport } from "./findings";

const FEEDBACK_URL = "https://github.com/sumitpurandare/ai-security-gate/issues/new/choose";
const SUPPORTED = new Set([".py", ".yaml", ".yml", ".json", ".toml", ".md"]);

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("aisg");
  const output = vscode.window.createOutputChannel("AI Security Gate");
  context.subscriptions.push(diagnostics, output);

  context.subscriptions.push(
    vscode.commands.registerCommand("aisg.scanWorkspace", async () => scanWorkspace(diagnostics, output)),
    vscode.commands.registerCommand("aisg.scanActiveFile", async () => {
      const document = vscode.window.activeTextEditor?.document;
      if (!document) return void vscode.window.showInformationMessage("AISG: Open a file before scanning.");
      await scanFile(document.uri, diagnostics, output);
    }),
    vscode.commands.registerCommand("aisg.clearFindings", () => {
      diagnostics.clear();
      output.appendLine("Findings cleared.");
    }),
    vscode.commands.registerCommand("aisg.openFeedback", async () => {
      await vscode.env.openExternal(vscode.Uri.parse(FEEDBACK_URL));
    })
  );

  const config = vscode.workspace.getConfiguration("aisg");
  if (config.get<boolean>("scanOnSave", true)) {
    context.subscriptions.push(vscode.workspace.onDidSaveTextDocument((document) => {
      if (SUPPORTED.has(path.extname(document.fileName).toLowerCase())) void scanFile(document.uri, diagnostics, output);
    }));
  }
  if (config.get<boolean>("scanOnOpen", false)) {
    context.subscriptions.push(vscode.workspace.onDidOpenTextDocument((document) => {
      if (SUPPORTED.has(path.extname(document.fileName).toLowerCase())) void scanFile(document.uri, diagnostics, output);
    }));
  }
  output.appendLine("AI Security Gate activated. Use “AISG: Scan Workspace” to begin.");
}

async function scanWorkspace(collection: vscode.DiagnosticCollection, output: vscode.OutputChannel): Promise<void> {
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (!folders.length) return void vscode.window.showWarningMessage("AISG: Open a workspace folder before scanning.");
  await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: "AI Security Gate: scanning workspace", cancellable: false }, async () => {
    collection.clear();
    let total = 0;
    for (const folder of folders) {
      try {
        const findings = await runScan(folder.uri.fsPath, folder.uri.fsPath);
        applyFindings(findings, folder.uri.fsPath, collection);
        total += findings.length;
        output.appendLine(`Scanned ${folder.name}: ${findings.length} finding(s).`);
      } catch (error) {
        output.appendLine(`Scan failed for ${folder.name}: ${errorMessage(error)}`);
        void vscode.window.showErrorMessage(`AISG scan failed: ${errorMessage(error)}. See Output → AI Security Gate.`);
      }
    }
    void vscode.window.showInformationMessage(`AISG workspace scan complete: ${total} finding(s).`);
  });
}

async function scanFile(uri: vscode.Uri, collection: vscode.DiagnosticCollection, output: vscode.OutputChannel): Promise<void> {
  const workspace = vscode.workspace.getWorkspaceFolder(uri);
  if (!workspace) return void vscode.window.showWarningMessage("AISG: The active file is not inside an open workspace.");
  try {
    const findings = await runScan(uri.fsPath, workspace.uri.fsPath);
    const fileFindings = findings.filter((finding) =>
      path.resolve(path.dirname(uri.fsPath), finding.path) === path.resolve(uri.fsPath)
    );
    collection.delete(uri);
    applyFindings(fileFindings, path.dirname(uri.fsPath), collection, uri.fsPath);
    output.appendLine(`Scanned ${path.relative(workspace.uri.fsPath, uri.fsPath)}: ${fileFindings.length} finding(s).`);
  } catch (error) {
    output.appendLine(`Scan failed for ${uri.fsPath}: ${errorMessage(error)}`);
    void vscode.window.showErrorMessage(`AISG scan failed: ${errorMessage(error)}. See Output → AI Security Gate.`);
  }
}

async function runScan(target: string, cwd: string): Promise<AisgFinding[]> {
  const config = vscode.workspace.getConfiguration("aisg");
  const executable = config.get<string>("executable", "aisg").trim() || "aisg";
  const policy = config.get<string>("policyPath", "").trim();
  const args = ["scan", target, "--format", "json"];
  if (policy) args.push("--policy", path.isAbsolute(policy) ? policy : path.resolve(cwd, policy));
  const timeout = Math.max(5, Math.min(300, config.get<number>("scanTimeoutSeconds", 60))) * 1000;

  const stdout = await new Promise<string>((resolve, reject) => {
    const child = spawn(executable, args, { cwd, shell: false, windowsHide: true });
    let data = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) { child.kill(); settled = true; reject(new Error(`AISG exceeded its ${timeout / 1000}s timeout.`)); }
    }, timeout);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      data += chunk;
      if (data.length > 10_000_000 && !settled) {
        child.kill(); settled = true; clearTimeout(timer);
        reject(new Error("AISG output exceeded the 10 MB safety limit."));
      }
    });
    child.stderr.on("data", (chunk: string) => { stderr += chunk; });
    child.on("error", (error) => {
      if (!settled) {
        settled = true; clearTimeout(timer);
        reject(new Error(`Could not start “${executable}”: ${error.message}. Install AISG and configure aisg.executable if needed.`));
      }
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true; clearTimeout(timer);
      if (code !== 0 && code !== 1) reject(new Error(`AISG exited with code ${code}: ${stderr.trim() || "no error details"}`));
      else resolve(data);
    });
  });
  return parseReport(stdout);
}

function applyFindings(findings: AisgFinding[], root: string, collection: vscode.DiagnosticCollection, onlyFile?: string): void {
  const grouped = new Map<string, vscode.Diagnostic[]>();
  for (const finding of findings) {
    const filePath = path.isAbsolute(finding.path) ? finding.path : path.resolve(root, finding.path);
    const line = Math.max(0, finding.line - 1);
    const severity = finding.severity.toLowerCase();
    const level = severity === "high" ? vscode.DiagnosticSeverity.Error
      : severity === "medium" ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
    const diagnostic = new vscode.Diagnostic(
      new vscode.Range(new vscode.Position(line, 0), new vscode.Position(line, 500)),
      `[${finding.rule_id}] ${finding.message}${finding.recommendation ? ` Fix: ${finding.recommendation}` : ""}`,
      level
    );
    diagnostic.source = "AI Security Gate";
    diagnostic.code = finding.rule_id;
    const entries = grouped.get(filePath) ?? [];
    entries.push(diagnostic);
    grouped.set(filePath, entries);
  }
  for (const [filePath, entries] of grouped) collection.set(vscode.Uri.file(filePath), entries);
  if (onlyFile && !grouped.has(onlyFile)) collection.set(vscode.Uri.file(onlyFile), []);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function deactivate(): void {}
