# CRS-Forge

**Cryptographically Bounded Autonomous Cyber Reasoning & Multi-Hop AST Dependency Slicing Engine**

[![C++17 Guard Kernel](https://img.shields.io/badge/Guard_Kernel-C%2B%2B17_CNG_%2F_OpenSSL-00599C?style=flat-square&logo=cplusplus)](cpp/)
[![Python Orchestrator](https://img.shields.io/badge/Orchestrator-Python_3.10%2B_%7C_FastAPI-3776AB?style=flat-square&logo=python)](python/)
[![Cryptography](https://img.shields.io/badge/Cryptography-ECDSA_P--256_%7C_RFC_6962-10B981?style=flat-square)](#system-architecture--6-layer-defense-matrix)
[![Test Suite](https://img.shields.io/badge/Tests-96%2F96_Passing_(77_Pytest_%2B_19_CTest)-22C55E?style=flat-square)](#verification--test-suites)
[![SARIF](https://img.shields.io/badge/Output-SARIF_v2.1.0-F59E0B?style=flat-square)](#quickstart--usage-guide)
[![Live Deployment](https://img.shields.io/badge/Render-Live_Studio-6366F1?style=flat-square)](https://crs-forge-enterprise.onrender.com)

> **Latest Live 3D Showcase Portal:** [https://headless-hjsudprrdla-tahaudaipurwala68-1411.wix-site-host.com/](https://headless-hjsudprrdla-tahaudaipurwala68-1411.wix-site-host.com/)

![CRS-Forge 3D Spatial Showcase](showcase/hero-preview.png)

**CRS-Forge** is a hybrid deterministic-and-agentic security platform that decouples **untrusted generative reasoning** from **fail-closed cryptographic policy enforcement**. Every repository read, AST slice, LLM prompt, and remediation patch is mediated through a native **C++17 ECDSA P-256 Guard kernel**, **multi-hop Abstract Syntax Tree (AST) dependency slicing**, and **tamper-evident hash-chained audit logs**.

---

## Live Deployment

| Surface | URL | Purpose |
| :--- | :--- | :--- |
| **3D Spatial Showcase Portal** | https://headless-hjsudprrdla-tahaudaipurwala68-1411.wix-site-host.com/ | Interactive 3D WebGL containment shield, isometric Guard stack & Command Center |
| **Landing & Research Portal** | https://crs-forge-enterprise.onrender.com/ | Live architecture overview, $N=450$ benchmark tables, and 6-layer security matrix |
| **Studio Command Center** | https://crs-forge-enterprise.onrender.com/studio | Interactive campaign orchestration, live telemetry, and workspace controls |
| **Operator Console** | https://crs-forge-enterprise.onrender.com/console | Session-scoped `X-API-Key` console, quickstart bootstrap, LLM fence tester, and SARIF/Patch inspector |
| **OpenAPI / Swagger UI** | https://crs-forge-enterprise.onrender.com/docs | Interactive REST API schema and endpoint explorer |
| **Liveness Health Check** | https://crs-forge-enterprise.onrender.com/health/live | Container health and uptime verification endpoint |

> **Note:** If your Render dashboard assigned a unique service subdomain suffix (e.g., `crs-forge-enterprise-xxxx.onrender.com`), update the base URL above to match your active Render service URL.

---

## Why CRS-Forge?

Deploying autonomous Cyber Reasoning Systems (CRS) and LLM code-remediation agents on production repositories exposes two systemic failure modes:

1. **Unbounded Tool & Filesystem Authority (Prompt Injection):** Standard agent frameworks grant reasoning loops direct file reads and subprocess execution. Malicious comments, crafted configuration files, or symlinks inside a repository can hijack agent control flow to exfiltrate `.env` secrets, private keys (`*.pem`), or execute arbitrary shell commands.
2. **Context-Window Dilution on Multi-Hop Vulnerabilities:** Feeding entire repositories or naive lexical retrieval chunks into an LLM degrades fault localization whenever a vulnerability spans multiple files, helper wrappers, or call-chain hops.

**CRS-Forge eliminates both bottlenecks:**
- **Zero-Trust Capability Bounding:** Untrusted agents never touch the filesystem or execution layer directly. Every action must pass a native **C++17 Guard** check against a canonical, **ECDSA P-256 signed scope contract** (`scope.json`) in **$p_{50} = 557.15\,\mu\text{s}$** with **0/64** adversarial fuzz escapes.
- **Static Multi-Hop AST Slicing:** Before any reasoning step runs, CRS-Forge constructs a static cross-file AST dependency graph and extracts minimal causal slices—cutting prompt tokens by **92.9%** while raising Mean Reciprocal Rank (MRR) to **0.900**.

---

## Empirical Research Benchmarks ($N = 450$)

Evaluated across a paired multi-hop vulnerability retrieval benchmark ($N = 450$ cross-file queries) and deterministic adversarial fuzzing harnesses (`benchmark/results/paper_evaluation_section.tex`):

| Metric | Baseline Retrieval | CRS-Forge (AST Slicing + Guard) | Delta / Significance |
| :--- | :---: | :---: | :--- |
| **Prompt Token Consumption** | 100.0% (Full Context) | **7.1%** | **-92.9% token reduction** |
| **Mean Reciprocal Rank (MRR)** | 0.412 | **0.900** | **+0.488 (+118.4%)** |
| **2-Hop Recall@10** | 0.280 | **0.655** | **+0.375** |
| **3-Hop Recall@10** | 0.165 | **0.500** | **+0.335** |
| **AST Graph Ablation Effect** | — | **Cliff's $\delta = +0.600$** | **Wilcoxon $p = 1.34 \times 10^{-37}$** |
| **C++17 Guard Decision Latency** | — | **$p_{50} = 557.15\,\mu\text{s}$** | Sub-millisecond FFI enforcement |
| **Adversarial Fuzz Containment** | — | **0 / 64 escapes** | 100% fail-closed rejection |

---

## System Architecture & 6-Layer Defense Matrix

```mermaid
flowchart TB
    subgraph ClientPlane["1. Ingress & Control Plane"]
        CLI["CRS-Forge CLI (init / scan / 70+ ops)"]
        WEB["Web Studio & Operator Console (XSS-Hardened UI)"]
        API["FastAPI Gateway (/api/v1/* + Constant-Time Auth)"]
    end

    subgraph GuardPlane["2. Native C++17 Cryptographic Guard Kernel (FFI)"]
        CANON["Canonical JSON Scope Parser (Strict Schema & Reject Unknown Fields)"]
        CRYPTO["ECDSA P-256 & SHA-256 Verifier (Windows CNG / OpenSSL)"]
        POLICY["Fail-Closed Policy Engine (Deny-Precedence Trie, Trust Zones, Tier-2 Tokens)"]
    end

    subgraph AnalysisPlane["3. Deterministic Analysis & Fenced Reasoning"]
        AST["Multi-Hop AST Dependency Slicer (92.9% Token Reduction)"]
        FENCE["Nonce-Fenced LLM Isolation Boundary"]
        AGENTS["6-Agent Guard-Mediated Pipeline (Review, AST, Deps, Patch, Verify, Attest)"]
    end

    subgraph StoragePlane["4. Persistence & Verifiable Attestation"]
        SQLITE[("SQLite WAL Store (campaigns.sqlite3)")]
        AUDIT[("Hash-Chained Audit Ledger (audit.jsonl + RFC 6962 Merkle)")]
        SARIF["SARIF v2.1.0 Report & Signed Remediation Patches"]
    end

    CLI --> API
    WEB --> API
    API --> CANON
    CANON --> CRYPTO
    CRYPTO --> POLICY
    POLICY -->|"Authorized Scope"| AST
    POLICY -->|"Denied / Tampered"| AUDIT
    AST --> FENCE
    FENCE --> AGENTS
    AGENTS --> POLICY
    AGENTS --> SQLITE
    AGENTS --> AUDIT
    AGENTS --> SARIF
```

### 6-Layer Deterministic Security Matrix

1. **Native C++17 ECDSA P-256 Guard Kernel (`cpp/`):** Compiled C++17 shared library invoked via zero-copy FFI. Parses signed scope contracts with strict unknown-field rejection, verifies ECDSA P-256 signatures via OS-level cryptographic providers (Windows CNG / OpenSSL), enforces epoch validity windows, and validates single-use **Tier-2 human approval tokens** prior to any mutation.
2. **MCP Canonical Path & Subshell Firewall:** Canonicalizes every filesystem target before evaluation, blocking `..` directory traversal, Unicode normalization spoofing, shell metacharacters, and unapproved subprocess invocations.
3. **Workspace Symlink & Secret Shield:** Resolves real physical paths (`realpath`) to defeat symlink escapes out of the workspace boundary and enforces deny-precedence glob rules over sensitive artifacts (`.env`, `secrets/**`, `*.pem`, `.crs-forge/`).
4. **`campaign_id` Traversal Lock:** Enforces strict alphanumeric/hyphen regex validation on all campaign correlation identifiers prior to artifact lookup or disk writes.
5. **Constant-Time API Authentication:** Protects `/api/v1/*` routes using `hmac.compare_digest` against configured API keys, paired with `sessionStorage`-scoped `X-API-Key` headers in the web console.
6. **Anti-Enumeration Webhook Gate & Nonce-Fenced LLM Isolation:** Wraps untrusted source code snippets inside per-request cryptographic nonces before passing context to external LLMs, preventing prompt-injection delimiter escapes, while normalizing webhook error responses to prevent tenant/project enumeration.

---

## Core Data Structures & Memory Model

CRS-Forge relies on five deterministic data structures across its C++17 kernel and Python orchestration runtime:

### 1. Canonical ECDSA P-256 Scope Contract (`scope.json`)
Every scan or remediation campaign is governed by an immutable, canonically serialized JSON policy signed by an authorized operator key:
```json
{
  "scope_id": "scope-CRS-Forge-1797318963",
  "owner_identity": "operator@crs-forge.local",
  "authorized_project": "CRS-Forge",
  "trust_zone": "ZONE_0_DEFENSIVE_DEV",
  "allowed_targets": ["C:/Users/user/Projects/CRS-Forge"],
  "excluded_targets": [".crs-forge", ".env", "secrets/**", "*.pem"],
  "allowed_operations": [
    "CODE_REVIEW",
    "STATIC_ANALYSIS",
    "DEPENDENCY_AUDIT",
    "SAFE_VALIDATION_TEST",
    "PATCH_GENERATION",
    "REGRESSION_TEST"
  ],
  "max_approved_tier": 2,
  "valid_from_epoch": 1797318000,
  "valid_until_epoch": 1799910000,
  "signature": {
    "algorithm": "ECDSA-P256-SHA256",
    "key_id": "crs-forge-local-key",
    "sig_b64": "..."
  }
}
```
- **Deny-Precedence Resolution:** In the C++17 `PolicyEngine`, `excluded_targets` strictly override `allowed_targets` on any prefix or glob match. Any path outside `allowed_targets` or matching an exclusion fails closed immediately.

### 2. Multi-Hop AST Dependency Graph ($G = (V, E)$)
- **Vertices ($V$):** Module files, class definitions, function declarations, and sensitive sink call sites extracted via deterministic AST traversal.
- **Directed Edges ($E$):** Import bindings, function call edges, and inter-procedural data-flow dependencies.
- **$k$-Hop Slicing Algorithm:** Given a candidate sink or entry point $v_0$, CRS-Forge computes the bounded $k$-hop causal neighborhood $S_k(v_0) = \{u \in V \mid \text{dist}_G(u, v_0) \le k\}$ ($k \in \{1, 2, 3\}$), serializing only minimal line-numbered AST slices. This eliminates 92.9% of irrelevant repository tokens while preserving cross-file exploit paths.

### 3. Nonce-Fenced LLM Prompt Envelope
- Untrusted repository code is never concatenated raw into system instructions.
- Each snippet is encapsulated inside a cryptographically random boundary tag (`<UNTRUSTED_CODE_NONCE_9f8a2c...> ... </UNTRUSTED_CODE_NONCE_9f8a2c...>`) accompanied by strict structural invariants verified by `POST /api/v1/llm/fence-check`.

### 4. Single-Use Tier-2 Human Approval Token
- Read-only analysis operates in **Tier 0 / Tier 1**. Any workspace mutation (`PATCH_GENERATION`, `apply-patch`, `open-remediation-pr`) requires a signed, scope-bound, short-TTL **Tier-2 token** (`mint-tier2-token`).
- Once consumed, the token's SHA-256 digest is committed to the replay database so intercepted tokens cannot be replayed.

### 5. Hash-Chained Audit Ledger (`audit.jsonl`) & RFC 6962 Merkle Tree
- Every policy decision (allow or deny), agent transition, and patch verification emits an append-only record $E_i$ linked to its predecessor via:
  $$H_i = \text{SHA256}\big(H_{i-1} \parallel \text{CanonicalJSON}(E_i)\big), \quad H_0 = 0^{64}$$
- Checkpoints are aggregated into an **RFC 6962 Merkle Transparency Tree** (`sign-checkpoint`), enabling offline inclusion proofs (`verify-transparency-proof`), cross-region federation (`federate-checkpoint`), and air-gapped data-diode capsules (`diode-export` / `diode-ingest`).

---

## Database & Persistence Architecture Flow

CRS-Forge separates mutable operational state from immutable cryptographic evidence across two synchronized storage planes:

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator / CI Pipeline
    participant API as FastAPI / CLI Orchestrator
    participant Guard as C++17 Guard Kernel (FFI)
    participant Engine as AST Slicer & 6-Agent Pipeline
    participant SQLite as SQLite WAL (campaigns.sqlite3)
    participant Ledger as Hash-Chained Audit (audit.jsonl)
    participant SARIF as SARIF v2.1.0 & Patch Store

    Op->>API: crs-forge scan / POST /api/v1/campaigns/run
    API->>Guard: Verify ECDSA P-256 Scope, Epoch & Tier-2 Token
    Guard-->>API: ALLOW (Policy Decision + Nonce Digest)
    API->>Ledger: Append Signed Decision Record H_i = SHA256(H_{i-1} || E_i)
    API->>Engine: Build Multi-Hop AST Graph & Slice Target Files (Deny-Filtered)
    Engine->>Engine: Run 6-Agent Analysis & Sandbox Patch Regression
    Engine->>SQLite: Upsert Campaign State, Findings & Replay Nonces (ACID Transaction)
    Engine->>Ledger: Append Patch Attestation & Final Audit Head
    Engine->>SARIF: Write report.sarif & Verified Unified Diffs
    SARIF-->>Op: Return SARIF Report, Report SHA-256 & Audit Status
```

| Storage Component | File / Engine | Persistence Model | Role & Integrity Guarantees |
| :--- | :--- | :--- | :--- |
| **Operational Relational Store** | `.crs-forge/campaigns.sqlite3` (SQLite WAL) | ACID Relational Tables | Tracks `correlation_id`, `project_id`, `status`, finding counts, verified patch metadata, multi-tenant job queues, and consumed Tier-2 replay nonces. |
| **Cryptographic Audit Log** | `.crs-forge/audit.jsonl` & `ops.jsonl` | Append-Only Hash-Chained JSONL | Every guard evaluation and agent step is linked via SHA-256 hash chaining; any single-byte edit breaks verification in `crs-forge verify-audit`. |
| **Trust & Key Registry** | `.crs-forge/trusted_keys.json` & `scope.json` | Canonical Signed JSON | Stores pinned ECDSA P-256 public keys, revocation lists, and signed workspace scope definitions. |
| **Interoperable Security Output** | `.crs-forge/report.sarif` | SARIF v2.1.0 JSON | Industry-standard static analysis interchange format consumable by VS Code SARIF Viewer, GitHub Code Scanning, and GitLab Security Dashboards. |

---

## Quickstart & Usage Guide

### 1. Local Installation (Python + C++17 Guard)

```powershell
# Clone the repository
git clone [https://github.com/tahaudaipurwala/CRS-Forge.git](https://github.com/tahaudaipurwala/CRS-Forge.git)
cd CRS-Forge

# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install CRS-Forge in editable mode with dev dependencies
pip install -e ./python[dev]

# Build and test the native C++17 Cryptographic Guard kernel
cmake -S cpp -B cpp/build
cmake --build cpp/build --config Debug
ctest --test-dir cpp/build -C Debug --output-on-failure
```

### 2. Three-Command Repository Quickstart

Run CRS-Forge inside any codebase to initialize cryptographic boundaries, execute a guarded scan, and launch the local Studio UI:

```powershell
# 1. Initialize an ECDSA P-256 operator keypair, trusted key registry, and signed scope
crs-forge init --workspace . --deny ".env,secrets/**,*.pem"

# 2. Run a C++17 Guard-mediated AST scan + sandbox verification and write SARIF v2.1.0
crs-forge scan --workspace . --out .crs-forge/report.sarif

# 3. Start the local FastAPI bridge & interactive Web Studio on [http://127.0.0.1:8000](http://127.0.0.1:8000)
uvicorn crs_forge.api:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Enterprise & Security Operations Workflows

| Workflow | Command | Description |
| :--- | :--- | :--- |
| **Verify Audit Chain** | `crs-forge verify-audit --audit-log .crs-forge/audit.jsonl` | Recomputes SHA-256 hash links from genesis $H_0$ to detect log tampering or truncation. |
| **Mint Tier-2 Approval** | `crs-forge mint-tier2-token --project-id CRS-Forge --approver-sub sec-lead --approver-email sec@org.io --key-id crs-forge-local-key --private-key .crs-forge/operator.pem` | Issues a single-use, time-bounded ECDSA P-256 token authorizing patch application or PR creation. |
| **RFC 6962 Checkpoint** | `crs-forge sign-checkpoint --log-path .crs-forge/transparency.log --key-id crs-forge-local-key --private-key .crs-forge/operator.pem` | Anchors evidence into an append-only Merkle tree and signs the Signed Tree Head (STH). |
| **Offline Auditor Kit** | `crs-forge export-auditor-kit --project-id CRS-Forge --trusted-keys .crs-forge/trusted_keys.json --audit-log .crs-forge/audit.jsonl --key-id crs-forge-local-key --private-key .crs-forge/operator.pem --out auditor_kit.json` | Packages self-contained cryptographic proofs for independent offline verification (`verify-auditor-kit`). |
| **Guard Microbenchmark** | `crs-forge benchmark-guard --iterations 120 --fuzz-cases 64` | Executes deterministic adversarial fuzzing and measures $p_{50}/p_{95}/p_{99}$ C++17 Guard latency. |

### 4. Core REST API Endpoints

| Method | Endpoint | Auth | Description |
| :--- | :--- | :---: | :--- |
| `GET` | `/health/live` | Public | Liveness probe returning service health and readiness status. |
| `POST` | `/api/v1/quickstart/bootstrap` | `X-API-Key` | Provisions an ephemeral ECDSA P-256 scope, workspace, and Tier-2 approval token for live testing. |
| `POST` | `/api/v1/campaigns/run` | `X-API-Key` | Executes the 6-agent C++17 Guard-mediated analysis and remediation pipeline. |
| `GET` | `/api/v1/campaigns` | `X-API-Key` | Lists persisted campaign runs, statuses, and finding counts from SQLite. |
| `GET` | `/api/v1/campaigns/{id}/sarif` | `X-API-Key` | Retrieves the signed SARIF v2.1.0 vulnerability report for a campaign. |
| `GET` | `/api/v1/campaigns/{id}/patches` | `X-API-Key` | Retrieves sandbox-verified remediation patches and diff attestations. |
| `POST` | `/api/v1/llm/fence-check` | `X-API-Key` | Validates untrusted code snippets against nonce-fencing and prompt-injection rules. |

---

## Repository Structure

```text
CRS-Forge/
├── cpp/                         # Native C++17 Cryptographic Guard Kernel (CNG / OpenSSL, Policy Engine, CTest suite)
├── python/
│   ├── src/crs_forge/
│   │   ├── api/                 # FastAPI REST endpoints, constant-time auth, and XSS-safe Operator Console
│   │   ├── cli/                 # 70+ CLI commands including `init`, `scan`, `sign-scope`, and `benchmark-guard`
│   │   ├── core/                # Multi-hop AST dependency slicer, 6-agent orchestrator, and sandbox runner
│   │   ├── models/              # Strict Pydantic/canonical guard contracts and trust-zone schemas
│   │   └── web/                 # Studio Command Center UI and live benchmark showcase
│   └── tests/                   # 77 Pytest unit, integration, and security-hardening tests
├── benchmark/                   # N=450 multi-hop retrieval harness, statistical ablation scripts & LaTeX tables
├── Dockerfile                   # Multi-stage C++17 + Python production container build
└── render.yaml                  # Render.com Infrastructure-as-Code deployment specification
```

---

## Verification & Test Suites

Run the complete automated verification suite across both the Python orchestrator (**77 tests**) and the native C++17 Guard kernel (**19 tests**):

```powershell
# Run all 77 Python unit, API, CLI, and security hardening tests
pytest -q

# Run all 19 C++17 Guard cryptographic, policy, and adversarial tests
ctest --test-dir cpp/build -C Debug --output-on-failure
```

---

## Author & License

Built by **Taha Udaipurwala** ([@tahaudaipurwala](https://github.com/tahaudaipurwala)). Released under the **MIT License**.
