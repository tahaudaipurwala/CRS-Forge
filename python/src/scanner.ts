import * as http from "http";
import * as https from "https";
import * as path from "path";

export interface VibeFinding {
  rule_id: string;
  severity: string;
  line: number;
  column: number;
  end_column: number;
  message: string;
  fix_title: string | null;
  auto_fixable: boolean;
}

export interface VibeReport {
  file_path: string;
  safe_to_launch: boolean;
  badge_state: "SAFE_TO_LAUNCH" | "ISSUES_DETECTED";
  badge_label: string;
  findings_count: number;
  fixes_applied_count: number;
  findings: VibeFinding[];
  patched_content: string | null;
  unified_diff: string;
}

const SECRET_RE =
  /\b(API_KEY|SECRET_KEY|PASSWORD|DB_PASSWORD|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)\s*=\s*(["'])([A-Za-z0-9_\-\/+=]{12,})\2/i;

export function runLocalInstantShield(filePath: string, content: string, autoFix: boolean): VibeReport {
  const ext = path.extname(filePath).toLowerCase();
  const lines = content.split(/\r?\n/);
  const findings: VibeFinding[] = [];
  let patched = content;
  let fixesApplied = 0;

  lines.forEach((lineText, idx) => {
    const lineNum = idx + 1;
    const trimmed = lineText.trim();
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      return;
    }

    const secretMatch = SECRET_RE.exec(lineText);
    if (secretMatch) {
      findings.push({
        rule_id: "VIBE-HARDCODED-SECRET",
        severity: "CRITICAL",
        line: lineNum,
        column: secretMatch.index + 1,
        end_column: secretMatch.index + secretMatch[0].length + 1,
        message: "Hardcoded secret/API key detected. Load from environment variables instead.",
        fix_title: "Replace hardcoded secret with environment lookup",
        auto_fixable: ext === ".py",
      });
    }

    if (ext === ".py") {
      if (/\byaml\.load\s*\(/.test(lineText) && !/Loader\s*=/.test(lineText)) {
        findings.push({
          rule_id: "PY-UNSAFE-YAML-LOAD",
          severity: "HIGH",
          line: lineNum,
          column: lineText.indexOf("yaml.load") + 1,
          end_column: lineText.indexOf("yaml.load") + 10,
          message: "yaml.load() without SafeLoader permits arbitrary code execution.",
          fix_title: "Upgrade yaml.load() to yaml.safe_load()",
          auto_fixable: true,
        });
      }
      if (/\beval\s*\(/.test(lineText) && !/\bast\.literal_eval\s*\(/.test(lineText)) {
        findings.push({
          rule_id: "PY-UNSAFE-EVAL",
          severity: "HIGH",
          line: lineNum,
          column: lineText.indexOf("eval(") + 1,
          end_column: lineText.indexOf("eval(") + 6,
          message: "eval() executes untrusted expressions; replace with ast.literal_eval().",
          fix_title: "Replace eval() with ast.literal_eval()",
          auto_fixable: true,
        });
      }
      if (/subprocess\.\w+\(.*shell\s*=\s*True/.test(lineText)) {
        findings.push({
          rule_id: "PY-SUBPROCESS-SHELL-TRUE",
          severity: "HIGH",
          line: lineNum,
          column: lineText.indexOf("shell=True") + 1,
          end_column: lineText.indexOf("shell=True") + 11,
          message: "subprocess(..., shell=True) enables OS command injection.",
          fix_title: "Set shell=False",
          auto_fixable: true,
        });
      }
    } else if (ext === ".c" || ext === ".cpp" || ext === ".cc" || ext === ".h" || ext === ".hpp") {
      if (/\bgets\s*\(/.test(lineText)) {
        findings.push({
          rule_id: "CPP-UNSAFE-GETS",
          severity: "CRITICAL",
          line: lineNum,
          column: lineText.indexOf("gets(") + 1,
          end_column: lineText.indexOf("gets(") + 6,
          message: "gets() causes unbounded stack buffer overflow (CWE-120).",
          fix_title: "Replace gets(buf) with fgets(buf, sizeof(buf), stdin)",
          auto_fixable: true,
        });
      }
    } else if (ext === ".js" || ext === ".jsx" || ext === ".ts" || ext === ".tsx") {
      if (/\.innerHTML\s*=/.test(lineText)) {
        findings.push({
          rule_id: "JSTS-DOM-XSS-INNERHTML",
          severity: "HIGH",
          line: lineNum,
          column: lineText.indexOf("innerHTML") + 1,
          end_column: lineText.indexOf("innerHTML") + 10,
          message: "Direct innerHTML assignment introduces DOM XSS risk; use textContent.",
          fix_title: "Replace innerHTML with textContent",
          auto_fixable: true,
        });
      }
    }
  });

  if (autoFix && findings.length > 0) {
    if (ext === ".py") {
      if (findings.some((f) => f.rule_id === "PY-UNSAFE-YAML-LOAD")) {
        patched = patched.replace(/\byaml\.load\(/g, "yaml.safe_load(");
        fixesApplied += 1;
      }
      if (findings.some((f) => f.rule_id === "PY-UNSAFE-EVAL")) {
        patched = patched.replace(/(?<!literal_)eval\(/g, "ast.literal_eval(");
        if (!patched.includes("import ast")) {
          patched = `import ast\n${patched}`;
        }
        fixesApplied += 1;
      }
      if (findings.some((f) => f.rule_id === "PY-SUBPROCESS-SHELL-TRUE")) {
        patched = patched.replace(/shell\s*=\s*True/g, "shell=False");
        fixesApplied += 1;
      }
      if (findings.some((f) => f.rule_id === "VIBE-HARDCODED-SECRET")) {
        patched = patched.replace(SECRET_RE, (_m, keyName) => `${keyName} = os.environ.get("${keyName}", "")`);
        if (!patched.includes("import os")) {
          patched = `import os\n${patched}`;
        }
        fixesApplied += 1;
      }
    } else if (ext === ".c" || ext === ".cpp" || ext === ".cc" || ext === ".h" || ext === ".hpp") {
      if (findings.some((f) => f.rule_id === "CPP-UNSAFE-GETS")) {
        patched = patched.replace(/\bgets\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)/g, "fgets($1, sizeof($1), stdin)");
        fixesApplied += 1;
      }
    } else if (ext === ".js" || ext === ".jsx" || ext === ".ts" || ext === ".tsx") {
      if (findings.some((f) => f.rule_id === "JSTS-DOM-XSS-INNERHTML")) {
        patched = patched.replace(/\.innerHTML\s*=/g, ".textContent =");
        fixesApplied += 1;
      }
    }
  }

  const remaining = fixesApplied > 0 ? runLocalInstantShield(filePath, patched, false).findings : findings;
  const safe = remaining.length === 0;

  return {
    file_path: filePath,
    safe_to_launch: safe,
    badge_state: safe ? "SAFE_TO_LAUNCH" : "ISSUES_DETECTED",
    badge_label: safe ? "Safe to Launch" : `CRS-Forge: ${remaining.length} Issue(s)`,
    findings_count: remaining.length,
    fixes_applied_count: fixesApplied,
    findings: remaining,
    patched_content: fixesApplied > 0 && patched !== content ? patched : null,
    unified_diff: "",
  };
}

export function queryBackendShield(
  serverUrl: string,
  filePath: string,
  content: string,
  autoFix: boolean
): Promise<VibeReport> {
  return new Promise((resolve, reject) => {
    const endpoint = new URL("/api/v1/editor/vibe-shield", serverUrl);
    const body = JSON.stringify({
      file_path: filePath,
      content,
      auto_fix: autoFix,
    });
    const transport = endpoint.protocol === "https:" ? https : http;
    const req = transport.request(
      endpoint,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
        },
        timeout: 1500,
      },
      (res) => {
        let raw = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          raw += chunk;
        });
        res.on("end", () => {
          if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
            try {
              resolve(JSON.parse(raw) as VibeReport);
            } catch (err) {
              reject(err);
            }
          } else {
            reject(new Error(`CRS-Forge server returned HTTP ${res.statusCode}`));
          }
        });
      }
    );
    req.on("error", reject);
    req.on("timeout", () => {
      req.destroy(new Error("CRS-Forge server request timed out"));
    });
    req.write(body);
    req.end();
  });
}