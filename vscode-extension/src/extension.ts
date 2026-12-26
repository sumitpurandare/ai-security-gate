import * as vscode from "vscode";
import { spawn } from "node:child_process";
import * as path from "node:path";
import * as fs from "node:fs";
import { AisgFinding, AisgScanReport, parseScanReport } from "./findings";
import { FindingsView } from "./findingsView";

const FEEDBACK_URL = "https://github.com/sumitpurandare/ai-security-gate/issues/new/choose";
const SUPPORTED = new Set([".py", ".yaml", ".yml", ".json", ".toml", ".md", ".ini", ".cfg", ".conf", ".properties"]);

function isSupportedFile(fileName: string): boolean {
  const baseName = path.basename(fileName).toLowerCase();
  const extension = path.extname(fileName).toLowerCase();
  return SUPPORTED.has(extension) || baseName === ".env" || baseName.startsWith(".env.");
}
let findingsView: FindingsView | undefined;
const MAX_OUTPUT = 10_000_000;
const MAX_STDERR = 1_000_000;

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("aisg");
  const output = vscode.window.createOutputChannel("AI Security Gate");
  findingsView = new FindingsView();
  context.subscriptions.push(
    vscode.window.registerTreeDataProvider("aisg.findingsView", findingsView)
  );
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
      if (isSupportedFile(document.fileName)) {
        void scanFile(document.uri, diagnostics, output);
      }
    }));
  }
  if (config.get<boolean>("scanOnOpen", false)) {
    context.subscriptions.push(vscode.workspace.onDidOpenTextDocument((document) => {
      if (isSupportedFile(document.fileName)) {
        void scanFile(document.uri, diagnostics, output);
      }
    }));
  }

  output.appendLine("AI Security Gate activated. Use “AISG: Scan Workspace” to begin.");
}

async function scanWorkspace(collection: vscode.DiagnosticCollection, output: vscode.OutputChannel): Promise<void> {
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (!folders.length) return void vscode.window.showWarningMessage("AISG: Open a workspace folder before scanning.");

  await vscode.window.withProgress({
    location: vscode.ProgressLocation.Notification,
    title: "AI Security Gate: scanning workspace",
    cancellable: false
  }, async () => {
    collection.clear();
    let total = 0;
    let scanErrors = 0;

    for (const folder of folders) {
      try {
        const report = await runScan(folder.uri.fsPath, folder.uri.fsPath);
        const accepted = applyFindings(report.findings, folder.uri.fsPath, collection);
        findingsView?.setFindings(report.findings);
        appendScanDiagnostics(report, output);
        scanErrors += report.summary?.error_count ?? 0;
        total += accepted;
        output.appendLine(`Scanned ${folder.name}: ${accepted} finding(s) accepted.`);
      } catch (error) {
        output.appendLine(`Scan failed for ${folder.name}: ${errorMessage(error)}`);
        void vscode.window.showErrorMessage(`AISG scan failed: ${errorMessage(error)}. See Output → AI Security Gate.`);
      }
    }

    if (scanErrors > 0) {
      void vscode.window.showWarningMessage(
        `AISG workspace scan incomplete: ${total} finding(s), ${scanErrors} scan error(s). See Output → AI Security Gate.`
      );
    } else {
      void vscode.window.showInformationMessage(`AISG workspace scan complete: ${total} finding(s).`);
    }
  });
}

async function scanFile(uri: vscode.Uri, collection: vscode.DiagnosticCollection, output: vscode.OutputChannel): Promise<void> {
  const workspace = vscode.workspace.getWorkspaceFolder(uri);
  if (!workspace) return void vscode.window.showWarningMessage("AISG: The active file is not inside an open workspace.");

  try {
    const report = await runScan(uri.fsPath, workspace.uri.fsPath);
    const fileFindings = report.findings.filter((finding) =>
      path.resolve(path.dirname(uri.fsPath), finding.path) === path.resolve(uri.fsPath) ||
      path.resolve(workspace.uri.fsPath, finding.path) === path.resolve(uri.fsPath)
    );

    collection.delete(uri);
    const accepted = applyFindings(fileFindings, workspace.uri.fsPath, collection, uri.fsPath);
    findingsView?.setFindings(fileFindings);
    appendScanDiagnostics(report, output);
    output.appendLine(`Scanned ${path.relative(workspace.uri.fsPath, uri.fsPath)}: ${accepted} finding(s) accepted.`);
  } catch (error) {
    output.appendLine(`Scan failed for ${uri.fsPath}: ${errorMessage(error)}`);
    void vscode.window.showErrorMessage(`AISG scan failed: ${errorMessage(error)}. See Output → AI Security Gate.`);
  }
}

function resolveExecutable(configured: string, cwd: string): string {
  const explicit = configured.trim() || "aisg";

  // Respect an explicitly configured path or command.
  if (explicit !== "aisg") return explicit;

  const candidates = process.platform === "win32"
    ? [".venv/Scripts/aisg.exe", "venv/Scripts/aisg.exe"]
    : [".venv/bin/aisg", "venv/bin/aisg"];

  for (const candidate of candidates) {
    const fullPath = path.resolve(cwd, candidate);
    if (fs.existsSync(fullPath)) return fullPath;
  }

  // Fall back to PATH.
  return explicit;
}

async function runScan(target: string, cwd: string): Promise<AisgScanReport> {
  const config = vscode.workspace.getConfiguration("aisg");
  const configured = config.get<string>("executable", "aisg");
  const executable = resolveExecutable(configured, cwd);
  const policy = config.get<string>("policyPath", "").trim();
  const args = ["scan", target, "--format", "json"];

  if (policy) args.push("--policy", path.isAbsolute(policy) ? policy : path.resolve(cwd, policy));

  const timeout = Math.max(5, Math.min(300, config.get<number>("scanTimeoutSeconds", 60))) * 1000;

  const stdout = await new Promise<string>((resolve, reject) => {
    const child = spawn(executable, args, { cwd, shell: false, windowsHide: true });
    let data = "";
    let stderr = "";
    let settled = false;

    const finishError = (error: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child.kill();
      reject(error);
    };

    const timer = setTimeout(() => {
      finishError(new Error(`AISG exceeded its ${timeout / 1000}s timeout.`));
    }, timeout);

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");

    child.stdout.on("data", (chunk: string) => {
      if (settled) return;
      data += chunk;
      if (data.length > MAX_OUTPUT) {
        finishError(new Error("AISG output exceeded the 10 MB safety limit."));
      }
    });

    child.stderr.on("data", (chunk: string) => {
      if (stderr.length < MAX_STDERR) stderr += chunk.slice(0, MAX_STDERR - stderr.length);
    });

    child.on("error", (error) => {
      finishError(new Error(
        `Could not start “${executable}”: ${error.message}. Install AISG or configure aisg.executable.`
      ));
    });

    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      if (code !== 0 && code !== 1 && code !== 3) {
        reject(new Error(`AISG exited with code ${code}: ${stderr.trim() || "no error details"}`));
      } else {
        resolve(data);
      }
    });
  });

  return parseScanReport(stdout);
}

function appendScanDiagnostics(report: AisgScanReport, output: vscode.OutputChannel): void {
  if (report.summary) {
    output.appendLine(
      `Coverage: scanned ${report.summary.scanned_files ?? 0}, unsupported ${report.summary.unsupported_files ?? 0}, skipped ${report.summary.skipped_files ?? 0}, errors ${report.summary.error_count ?? 0}.`
    );
  }
  for (const diagnostic of report.diagnostics) {
    output.appendLine(
      `[${diagnostic.severity.toUpperCase()}] ${diagnostic.code} ${diagnostic.path}: ${diagnostic.message}`
    );
  }
  if ((report.summary?.error_count ?? 0) > 0) {
    void vscode.window.showWarningMessage(
      `AISG scan incomplete: ${report.summary?.error_count} scan error(s). See Output → AI Security Gate.`
    );
  }
}

function isInsideRoot(root: string, candidate: string): boolean {
  const relative = path.relative(path.resolve(root), path.resolve(candidate));
  return relative === "" || (
    relative !== ".." &&
    !relative.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(relative)
  );
}

function applyFindings(
  findings: AisgFinding[],
  root: string,
  collection: vscode.DiagnosticCollection,
  onlyFile?: string
): number {
  const grouped = new Map<string, vscode.Diagnostic[]>();
  let accepted = 0;

  for (const finding of findings) {
    const filePath = path.isAbsolute(finding.path)
      ? path.resolve(finding.path)
      : path.resolve(root, finding.path);

    if (!isInsideRoot(root, filePath)) continue;
    if (onlyFile && filePath !== path.resolve(onlyFile)) continue;

    const line = Math.max(0, finding.line - 1);
    const severity = finding.severity.toLowerCase();

    const level = severity === "critical" || severity === "high"
      ? vscode.DiagnosticSeverity.Error
      : severity === "medium"
        ? vscode.DiagnosticSeverity.Warning
        : vscode.DiagnosticSeverity.Information;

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
    accepted++;
  }

  for (const [filePath, entries] of grouped) {
    collection.set(vscode.Uri.file(filePath), entries);
  }

  if (onlyFile && !grouped.has(path.resolve(onlyFile))) {
    collection.set(vscode.Uri.file(path.resolve(onlyFile)), []);
  }

  return accepted;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function deactivate(): void {}
