import * as vscode from "vscode";
import { VibeReport } from "./scanner";

export class SafeToLaunchStatusBar {
  private readonly item: vscode.StatusBarItem;

  constructor() {
    this.item = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 200);
    this.item.name = "CRS-Forge Safe to Launch";
    this.setIdle();
    this.item.show();
  }

  public setIdle(): void {
    this.item.text = "$(shield) CRS-Forge: Ready";
    this.item.tooltip = "Click to scan active file with CRS-Forge Vibe-Coder Shield";
    this.item.backgroundColor = undefined;
    this.item.command = "crsForge.scanCurrentFile";
  }

  public setScanning(): void {
    this.item.text = "$(sync~spin) CRS-Forge: Scanning...";
    this.item.tooltip = "Analyzing file with CRS-Forge Vibe-Coder Shield";
    this.item.backgroundColor = undefined;
  }

  public updateFromReport(report: VibeReport): void {
    if (report.safe_to_launch) {
      this.item.text = "$(pass-filled) Safe to Launch";
      this.item.tooltip = `CRS-Forge verified 0 security issues in ${report.file_path}`;
      this.item.backgroundColor = undefined;
      this.item.command = "crsForge.scanCurrentFile";
    } else {
      this.item.text = `$(warning) CRS-Forge: ${report.findings_count} Issue(s) — Click to Fix`;
      this.item.tooltip = `${report.findings_count} security issue(s) found. Click to auto-fix safe issues.`;
      this.item.backgroundColor = new vscode.ThemeColor("statusBarItem.warningBackground");
      this.item.command = "crsForge.fixAllInFile";
    }
  }

  public dispose(): void {
    this.item.dispose();
  }
}