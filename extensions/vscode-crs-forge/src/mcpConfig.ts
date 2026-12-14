import * as fs from "fs";
import * as path from "path";

export function buildMcpFirewallConfig(cliExecutable: string, workspaceRoot: string): Record<string, unknown> {
  return {
    mcpServers: {
      "crs-forge-firewall": {
        command: cliExecutable,
        args: [
          "mcp-proxy",
          "--scope-file",
          path.join(workspaceRoot, ".crs-forge", "signed_scope.json"),
          "--trusted-keys",
          path.join(workspaceRoot, ".crs-forge", "trusted_keys.json"),
          "--workspace-dir",
          workspaceRoot,
          "--audit-log",
          path.join(workspaceRoot, "logs", "mcp_guard_audit.jsonl"),
        ],
      },
    },
  };
}

export function installMcpConfigsForWorkspace(workspaceRoot: string, cliExecutable: string): string[] {
  const written: string[] = [];
  const configObj = buildMcpFirewallConfig(cliExecutable, workspaceRoot);
  const serialized = JSON.stringify(configObj, null, 2) + "\n";

  for (const relDir of [".cursor", ".vscode"]) {
    const targetDir = path.join(workspaceRoot, relDir);
    fs.mkdirSync(targetDir, { recursive: true });
    const mcpFile = path.join(targetDir, "mcp.json");
    fs.writeFileSync(mcpFile, serialized, "utf8");
    written.push(mcpFile);
  }
  return written;
}