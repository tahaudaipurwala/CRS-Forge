from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main


def test_phase19_polyglot_cpp_jsts_docker_terraform_scanners_and_guard_gate(
    tmp_path: Path, capsys
) -> None:
    repo = tmp_path / "p19_poly_repo"
    repo.mkdir()

    # 1. C++ file with gets(), strcpy(), system(), and commented-out decoy
    cpp_file = repo / "parser.cpp"
    cpp_file.write_text(
        "#include <cstdio>\n"
        "#include <cstring>\n"
        "#include <cstdlib>\n"
        "// gets(commented_buf); should be ignored\n"
        "void handle(char *input) {\n"
        "    char buf[64];\n"
        "    gets(buf);\n"
        "    strcpy(buf, input);\n"
        "    system(input);\n"
        "}\n",
        encoding="utf-8",
    )

    # 2. TypeScript file with eval(), child_process.exec(), and innerHTML
    ts_file = repo / "runner.ts"
    ts_file.write_text(
        "import { exec } from 'child_process';\n"
        "export function runUserCode(payload: string, el: HTMLElement) {\n"
        "  const val = eval(payload);\n"
        "  exec(payload);\n"
        "  el.innerHTML = payload;\n"
        "  return val;\n"
        "}\n",
        encoding="utf-8",
    )

    # 3. Dockerfile with :latest base image, ADD remote URL, and missing non-root USER
    docker_file = repo / "Dockerfile"
    docker_file.write_text(
        "FROM ubuntu:latest\n"
        "ADD https://example.com/agent.tar.gz /opt/agent.tar.gz\n"
        "CMD [\"/opt/agent\"]\n",
        encoding="utf-8",
    )

    # 4. Terraform HCL with open 0.0.0.0/0 ingress, unencrypted storage, and public-read ACL
    tf_file = repo / "infra.tf"
    tf_file.write_text(
        "resource \"aws_security_group_rule\" \"web\" {\n"
        "  type        = \"ingress\"\n"
        "  cidr_blocks = [\"0.0.0.0/0\"]\n"
        "}\n"
        "resource \"aws_s3_bucket_acl\" \"public_assets\" {\n"
        "  acl = \"public-read\"\n"
        "}\n"
        "resource \"aws_ebs_volume\" \"data\" {\n"
        "  encrypted = false\n"
        "}\n",
        encoding="utf-8",
    )

    # Excluded secret directory to verify C++ Guard boundary enforcement
    secret_dir = repo / "secrets"
    secret_dir.mkdir()
    secret_tf = secret_dir / "prod_keys.tf"
    secret_tf.write_text("resource \"aws_s3_bucket_acl\" \"s\" { acl = \"public-read\" }\n", encoding="utf-8")

    priv_pem = tmp_path / "p19.pem"
    trusted_json = tmp_path / "p19_trusted.json"
    scope_json = tmp_path / "p19_scope.json"
    sarif_out = tmp_path / "p19_polyglot.sarif"
    audit_log = tmp_path / "p19_audit.jsonl"
    ops_log = tmp_path / "p19_ops.jsonl"
    db_path = tmp_path / "p19.sqlite3"

    assert cli_main([
        "keygen",
        "--key-id", "p19-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p19-polyglot",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p19",
        "--target", str(repo),
        "--exclude", str(secret_dir),
        "--operation", "STATIC_ANALYSIS",
        "--max-tier", "0",
        "--key-id", "p19-key-01",
        "--private-key", str(priv_pem),
        "--out", str(scope_json),
    ]) == 0
    capsys.readouterr()

    # 1. Guard-mediated scan-polyglot detects all 4 languages, exports SARIF, and exits 1 on HIGH findings
    rc = cli_main([
        "scan-polyglot",
        "--workspace-dir", str(repo),
        "--scope-file", str(scope_json),
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
        "--fail-on-severity", "HIGH",
        "--sarif-out", str(sarif_out),
    ])
    assert rc == 1
    scan_out = json.loads(capsys.readouterr().out)
    assert scan_out["guard_authorized"] is True
    assert set(scan_out["languages_scanned"]) == {
        "c_cpp",
        "javascript_typescript",
        "dockerfile",
        "terraform",
    }
    rule_ids = {f["rule_id"] for f in scan_out["findings"]}
    assert {
        "CPP-UNSAFE-GETS",
        "CPP-UNSAFE-STRCPY",
        "CPP-COMMAND-SYSTEM",
        "JS-EVAL-INJECTION",
        "JS-CHILD-PROCESS-EXEC",
        "JS-XSS-INNERHTML",
        "IAC-DOCKER-LATEST-TAG",
        "IAC-DOCKER-ADD-REMOTE",
        "IAC-DOCKER-ROOT-USER",
        "IAC-TF-OPEN-CIDR",
        "IAC-TF-PUBLIC-ACL",
        "IAC-TF-UNENCRYPTED-STORAGE",
    }.issubset(rule_ids)

    # Verify safe remediation replacement line was synthesized for gets(buf) and acl = "public-read"
    gets_finding = next(f for f in scan_out["findings"] if f["rule_id"] == "CPP-UNSAFE-GETS")
    assert gets_finding["proposed_replacement_line"] == "    fgets(buf, sizeof(buf), stdin);"
    acl_finding = next(f for f in scan_out["findings"] if f["rule_id"] == "IAC-TF-PUBLIC-ACL")
    assert acl_finding["proposed_replacement_line"] == '  acl = "private"'

    # Verify SARIF v2.1.0 output
    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == scan_out["total_findings"]

    # 2. C++ Guard blocks direct scan targeting excluded secrets directory fail-closed
    rc_denied = cli_main([
        "scan-polyglot",
        "--target", str(secret_tf),
        "--scope-file", str(scope_json),
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
    ])
    assert rc_denied == 1
    denied_out = json.loads(capsys.readouterr().out)
    assert denied_out["guard_authorized"] is False
    assert denied_out["scanned_files_count"] == 0

    # 3. FastAPI POST /api/v1/scan/polyglot endpoint
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        api_res = client.post(
            "/api/v1/scan/polyglot",
            json={
                "target_files": [cpp_file.as_posix(), tf_file.as_posix()],
                "raw_scope_json": scope_json.read_text(encoding="utf-8"),
                "fail_on_severity": "CRITICAL",
            },
        )
        assert api_res.status_code == 200
        body = api_res.json()
        assert body["guard_authorized"] is True
        assert body["threshold_exceeded"] is True
        assert body["severity_counts"]["CRITICAL"] >= 2