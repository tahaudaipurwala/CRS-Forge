import * as vscode from "vscode";
import { installMcpConfigsForWorkspace } from "./mcpConfig";
import { VibeCoderQuickFixProvider } from "./quickFixProvider";
import { queryBackendShield, runLocalInstantShield, VibeReport } from "./scanner";
import { SafeToLaunchStatusBar } from "./statusBar";

function mapSeverity(sev: string): vscode.DiagnosticSeverity {
  const upper = sev.toUpperCase();
  if (upper === "CRITICAL" || upper === "HIGH") {
    return vscode.DiagnosticSeverity.Error;
  }
  if (upper === "MEDIUM") {
    return vscode.DiagnosticSeverity.Warning;
  }
  return vscode.DiagnosticSeverity.Information;
}

async function evaluateDocument(
  doc: vscode.TextDocument,
  autoFix: boolean
): Promise<VibeReport> {
  const cfg = vscode.workspace.getConfiguration("crsForge");
  const mode = cfg.get<string>("mode", "hybrid");
  const serverUrl = cfg.get<string>("serverUrl", "http://127.0.0.1:8080");
  const filePath = doc.uri.fsPath;
  const content = doc.getText();

  if (mode === "hybrid") {
    try {
      return await queryBackendShield(serverUrl, filePath, content, autoFix);
    } catch {
      // Seamless local fallback when daemon is offline
    }
  }
  return runLocalInstantShield(filePath, content, autoFix);
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("crs-forge");
  const statusBar = new SafeToLaunchStatusBar();

  const publishDiagnostics = (doc: vscode.TextDocument, report: VibeReport): void => {
    const items = report.findings.map((f) => {
      const startLine = Math.max(0, f.line - 1);
      const startCol = Math.max(0, f.column - 1);
      const endCol = Math.max(startCol + 1, f.end_column - 1);
      const range = new vscode.Range(startLine, startCol, startLine, endCol);
      const diag = new vscode.Diagnostic(range, `[${f.rule_id}] ${f.message}`, mapSeverity(f.severity));
      diag.source = "CRS-Forge";
      diag.code = f.rule_id;
      return diag;
    });
    diagnostics.set(doc.uri, items);
    statusBar.updateFromReport(report);
  };

  const scanDocument = async (doc: vscode.TextDocument | undefined): Promise<void> => {
    if (!doc || doc.uri.scheme !== "file") {
      return;
    }
    statusBar.setScanning();
    const report = await evaluateDocument(doc, false);
    publishDiagnostics(doc, report);
  };

  const fixDocument = async (targetUri?: vscode.Uri): Promise<void> => {
    const editor = vscode.window.activeTextEditor;
    const doc = targetUri
      ? await vscode.workspace.openTextDocument(targetUri)
      : editor?.document;
    if (!doc || doc.uri.scheme !== "file") {
      return;
    }

    statusBar.setScanning();
    const report = await evaluateDocument(doc, true);
    if (report.patched_content !== null && report.fixes_applied_count > 0) {
      const fullRange = new vscode.Range(
        doc.positionAt(0),
        doc.positionAt(doc.getText().length)
      );
      const edit = new vscode.WorkspaceEdit();
      edit.replace(doc.uri, fullRange, report.patched_content);
      await vscode.workspace.applyEdit(edit);
      await doc.save();
      vscode.window.showInformationMessage(
        `CRS-Forge Vibe-Coder Shield applied ${report.fixes_applied_count} verified fix(es).`
      );
    }
    publishDiagnostics(doc, report);
  };

  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.languages.registerCodeActionsProvider(
      { scheme: "file" },
      new VibeCoderQuickFixProvider(),
      { providedCodeActionKinds: VibeCoderQuickFixProvider.providedCodeActionKinds }
    ),
    vscode.commands.registerCommand("crsForge.scanCurrentFile", () =>
      scanDocument(vscode.window.activeTextEditor?.document)
    ),
    vscode.commands.registerCommand("crsForge.fixAllInFile", (uri?: vscode.Uri) =>
      fixDocument(uri)
    ),
    vscode.commands.registerCommand("crsForge.configureMcpFirewall", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0];
      if (!folder) {
        vscode.window.showWarningMessage("Open a workspace folder first to configure CRS-Forge MCP Firewall.");
        return;
      }
      const cliExe = vscode.workspace
        .getConfiguration("crsForge")
        .get<string>("cliExecutable", "crs-forge");
      const files = installMcpConfigsForWorkspace(folder.uri.fsPath, cliExe);
      vscode.window.showInformationMessage(
        `CRS-Forge MCP Firewall installed at: ${files.join(", ")}`
      );
    }),
    vscode.commands.registerCommand("crsForge.toggleAutoShield", async () => {
      const cfg = vscode.workspace.getConfiguration("crsForge");
      const current = cfg.get<boolean>("scanOnSave", true);
      await cfg.update("scanOnSave", !current, vscode.ConfigurationTarget.Workspace);
      vscode.window.showInformationMessage(
        `CRS-Forge Real-Time Save Shield: ${!current ? "ENABLED" : "DISABLED"}`
      );
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const enabled = vscode.workspace
        .getConfiguration("crsForge")
        .get<boolean>("scanOnSave", true);
      if (enabled) {
        void scanDocument(doc);
      }
    }),
    vscode.window.onDidChangeActiveTextEditor((ed) => {
      if (ed?.document) {
        void scanDocument(ed.document);
      }
    })
  );

  if (vscode.window.activeTextEditor?.document) {
    void scanDocument(vscode.window.activeTextEditor.document);
  }
}

export function deactivate(): void {}