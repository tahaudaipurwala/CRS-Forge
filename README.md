# CRS-Forge

> **Latest Live Link:** [https://headless-hjsudprrdla-tahaudaipurwala68-1411.wix-site-host.com/](https://headless-hjsudprrdla-tahaudaipurwala68-1411.wix-site-host.com/)

![CRS-Forge Live Showcase](showcase/hero-preview.png)


[![Live Showcase](https://img.shields.io/badge/Live_Showcase-CRS--Forge_3D-10B981?style=for-the-badge)](https://headless-hjsudprrdla-tahaudaipurwala68-1411.wix-site-host.com/)
[![C++17 Guard](https://img.shields.io/badge/C%2B%2B17_Guard-CNG_%2F_OpenSSL-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](#architecture)
[![Tests](https://img.shields.io/badge/Tests-96%2F96_Passing-22C55E?style=for-the-badge)](#quickstart)
[![Benchmarks](https://img.shields.io/badge/N%3D450_Benchmark--92.9%25_Tokens-F59E0B?style=for-the-badge)](#benchmark-results-n--450)

**Cryptographically Bounded Autonomous Cyber Reasoning** — decoupling untrusted generative reasoning from fail-closed policy enforcement via an ECDSA P-256 signed scope shield, a native C++17 Guard Kernel, and $k$-hop AST dependency slicing.

> **Latest Live Link:** [https://headless-hjsudprrdla-tahaudaipurwala68-1411.wix-site-host.com/](https://headless-hjsudprrdla-tahaudaipurwala68-1411.wix-site-host.com/)

![CRS-Forge Live Showcase](showcase/hero-preview.png)

---

## Benchmark Results ($N = 450$)

Evaluated across **450 paired multi-hop queries** and **64 adversarial fuzzing vectors**:

| Metric | Result | Benchmark Detail |
| :--- | :---: | :--- |
| **Prompt Token Volume** | **-92.9%** | `7.1%` context retained ($k = 2$ hop AST slice $G = (V, E)$) |
| **Mean Reciprocal Rank (MRR)** | **0.900 (+118.4%)** | Cliff's $\delta = +0.600$ · Wilcoxon $p = 1.34 \times 10^{-37}$ |
| **Guard Decision Latency** | **557.15 µs** | $p_{50}$ native C++17 FFI (`CNG` / `OpenSSL`) policy enforcement |
| **Adversarial Fuzz Containment** | **0 / 64 Escapes** | Fail-closed containment across 64 injection & traversal vectors |
| **Verification Suite** | **96 / 96 Passing** | Unit, FFI boundary, and cryptographic ledger tests |

---

## Architecture

CRS-Forge enforces a **Spatial 6-Layer Defense-in-Depth** boundary between LLM agents and local repositories:

1. **Cryptographic Scope Contract (`scope.json`):** ECDSA P-256 signed capability manifest defining allowed read/write paths, commands, and hop bounds.
2. **Native C++17 Guard Kernel (`CNG` / `OpenSSL`):** Sub-millisecond ($557.15\ \mu\text{s}$ $p_{50}$) fail-closed FFI policy gate blocking path traversal, symlink escapes, and unauthorized mutations.
3. **$k$-Hop AST Dependency Slicing ($G = (V, E)$):** Extracts minimal symbol definitions and call-graph dependencies within $k$ hops instead of injecting full source files.
4. **Prompt-Injection & Secret Fencing:** Sanitizes untrusted repository content and redacts credentials prior to agent context assembly.
5. **RFC 6962 Hash-Chained Audit Ledger:** Appends every context slice, guard decision, and file edit to a tamper-evident SHA-256 Merkle/hash chain.
6. **VS Code & MCP Integration:** Exposes guarded tools over the Model Context Protocol (MCP) and outputs SARIF diagnostics directly into Visual Studio Code.

---

## Quickstart

### 1. Build the C++17 Guard Kernel & Install Python Orchestrator
```powershell
cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build cpp/build --config Release
pip install -e ./python[dev]
```

### 2. Initialize Cryptographic Workspace Scope
```powershell
crs-forge init --workspace .
```

### 3. Run a Guarded Multi-Hop Scan & Start the Local Server
```powershell
crs-forge scan --target src/ --hops 2
crs-forge serve --host 127.0.0.1 --port 8000
```


