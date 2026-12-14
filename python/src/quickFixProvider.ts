import * as vscode from "vscode";

export class VibeCoderQuickFixProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const crsDiagnostics = context.diagnostics.filter((d) => d.source === "CRS-Forge");
    if (crsDiagnostics.length === 0) {
      return [];
    }

    const fixAllAction = new vscode.CodeAction(
      "Fix with CRS-Forge Vibe-Coder Shield (Auto-Patch & Verify)",
      vscode.CodeActionKind.QuickFix
    );
    fixAllAction.diagnostics = crsDiagnostics;
    fixAllAction.isPreferred = true;
    fixAllAction.command = {
      command: "crsForge.fixAllInFile",
      title: "Fix with CRS-Forge Vibe-Coder Shield",
      arguments: [document.uri],
    };

    return [fixAllAction];
  }
}