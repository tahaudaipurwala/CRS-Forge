# CRS-Forge v1.0

**CRS-Forge** is a fail-closed, cryptographically governed Cyber Reasoning System for defensive vulnerability analysis, automated remediation synthesis, regression verification, and compliance auditing. Every sensitive action is mediated by an isolated **C++17 / OpenSSL Guard FFI boundary** (`crs_guard_ffi`) that verifies ECDSA P-256 scope signatures, enforces path/zone/tier boundaries, blocks replay attacks, and writes tamper-evident SHA-256 hash-chained JSONL audit logs before any Python agent, scanner, LLM connector, or patch applier executes.

---

## Architecture Overview

```text
+-----------------------------------------------------------------------------------+

|                        Human Operator / CI-CD / FastAPI REST                      |
|  (ECDSA P-256 Keyring, Signed Scope Documents, Tier-2 Human Approval Tokens)      |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+

|                   C++17 Cryptographic Policy Guard (crs_guard_ffi)                |
|  * Canonical JSON Scope Parser (Rejects unknown fields, traversal, expired TTL)   |
|  * OpenSSL EVP ECDSA P-256 Signature & Keyring Verification (Fail-Closed)         |
|  * Zone / Operation / Tier / Exclusion Precedence & Nonce Anti-Replay Cache       |
|  * Append-Only SHA-256 Hash-Chained Audit Ledger (JSONL)                          |
+-----------------------------------------+-----------------------------------------+
                                          |
                     ALLOW + Audit Hash   |   DENY (Fail-Closed)
                                          v
+-----------------------------------------------------------------------------------+

|               Python Multi-Agent Defensive Pipeline & Governance                  |
|  * 6-Agent Defensive Orchestrator (Deterministic / LLM Hybrid / LLM Strict)       |
|  * Nonce-Isolated Prompt Injection Fence & Token-Budgeted LLM Connectors          |
|  * Polyglot & IaC Scanners (Python AST, C/C++, JS/TS, Dockerfile, Terraform)      |
|  * Isolated Regression Sandbox, TOCTOU Patch Applier & Signed Release Attestation |
|  * SARIF v2.1.0, ArcSight CEF SIEM Stream, Policy-as-Code & Air-Gap Bundles       |
+-----------------------------------------------------------------------------------+
```

---

## Quickstart (Local Build & Verification)

1. **Build C++17 Guard FFI & Run GoogleTest Suite:**
   `cmake -S . -B cpp/build -DCMAKE_BUILD_TYPE=Release && cmake --build cpp/build --config Release --parallel && ctest --test-dir cpp/build -C Release --output-on-failure`
2. **Install Python Package & Run Integration Suite:**
   `pip install --no-build-isolation --no-deps -e python && pytest python/tests`
3. **Sign Scope, Run CI Gate & Verify Audit Chain:**
   `crs-forge keygen --key-id prod-key-01 --private-key secrets/prod_v1.pem --trusted-keys config/trusted_keys.json`

---

## Hardened Linux Container Deployment

- **Unprivileged Execution:** Runs strictly as UID/GID `10001:10001` (`crsforge`) with `/usr/sbin/nologin` and zero compilers in the runtime stage.
- **Immutable Root Filesystem:** `read_only: true` with isolated `noexec,nosuid` `/tmp` `tmpfs` and `:ro` mounts for `config/` and `workspace/`.
- **Capability & Privilege Lockdown:** `cap_drop: ["ALL"]`, `security_opt: ["no-new-privileges:true"]`, PID limit (`256`), and loopback binding (`127.0.0.1:8000`).

---

## Threat-Model Mitigation Matrix

| Threat Vector | Enforcement Layer | Mitigation |
| :--- | :--- | :--- |
| **Unsigned or Tampered Scope** | C++17 `CryptoVerifier` | OpenSSL ECDSA P-256 verification over canonical JSON; fails closed on any byte mutation or retired `key_id`. |
| **Prompt Injection in Target Code** | `PromptInjectionFence` + C++ Guard | Random hex-nonce XML delimiters neutralize breakout tags; C++ Guard blocks unauthorized targets/tiers. |
| **Path Traversal & Secret Exfiltration** | C++17 `ScopeParser` & `PolicyEngine` | Canonical path normalization rejects `..`, enforces winning `excluded_targets` (`.env`, `secrets`), and blocks egress by default. |
| **Unauthorized Live Code Modification** | Tier-2 Token + TOCTOU Hash Check | Tier-2 actions require an explicit approval token, `--confirm-apply`, and matching pre-apply SHA-256 base digests. |
| **Audit Log Tampering or Truncation** | C++17 `AuditLogger` + `verify-release` | Every record chains `SHA256(prev_hash || canonical_entry)` and release attestations anchor chain head hash and entry count. |
