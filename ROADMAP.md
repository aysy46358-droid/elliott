# ELLIOTT — Engineering Roadmap & Future Releases

**Current Stable Release:** `v1.0.0` (Production-Ready, Zero External Dependencies)  
**Maintainer & Author:** Ahmad Salman Issa

This document outlines the planned architectural upgrades for upcoming versions of **ELLIOTT**. The `v1.0.0` codebase remains frozen and stable while new capabilities are engineered and verified in isolated stages.

---

## 1. Release Milestones Overview

| Version | Status | Core Focus |
| :--- | :--- | :--- |
| **`v1.0.0`** | **Released (Stable)** | 4-Track Static Audit, Cross-File Taint, Sync/Async Runtime Fuzzer, 8-Class AST Mutator, GitHub Pages & Wheel Packaging. |
| **`v1.1.0`** | **Planned (Next)** | External Configuration (`.elliott.toml`), Standard `SARIF` Security Output, Expanded Web Taint (`FastAPI`/`Flask`), `pre-commit` Hook Support & Version Sync. |
| **`v2.0.0`** | **Future Vision** | Incremental AST Caching for Monorepos, Async/Exception Mutation Classes & Direct IDE Diagnostics. |

---

## 2. Planned Capabilities for `v1.1.0` (Detailed Plan)

1. **Project-Level Configuration (`.elliott.toml` / `pyproject.toml`):**
   - **Goal:** Allow teams to customize McCabe complexity thresholds (`CC`), Shannon entropy limits, and architectural layer directory names (`handlers/`, `services/`, `repositories/`) without modifying ELLIOTT source code.
2. **Standard `SARIF` Report Exporter (`--sarif`):**
   - **Goal:** Emit industry-standard Static Analysis Results Interchange Format (`SARIF 2.1.0`) so findings render natively inside GitHub Code Scanning (`Security` tab) and VS Code problem panels.
3. **Expanded Cross-File Taint Sinks & Web Sources:**
   - **Goal:** Extend inter-procedural taint tracking to recognize `FastAPI` and `Flask` request inputs flowing into `Path Traversal` (`open()`, `Path.write_text()`) and unsafe deserialization (`yaml.load()`).
4. **Native `pre-commit` Framework Integration (`.pre-commit-hooks.yaml`):**
   - **Goal:** Provide `.pre-commit-hooks.yaml` so any repository can enforce `elliott audit` automatically before every local `git commit` and block defective code from reaching GitHub.
5. **Async & Exception-Handling Mutation Operators:**
   - **Goal:** Add AST mutation classes targeting `try/except` handlers and `await` expressions to verify fault-tolerance test coverage.
6. **Automated Package Version Synchronization:**
   - **Goal:** Synchronize `pyproject.toml` version metadata with Git release tags (`elliott-1.1.0-py3-none-any.whl`).

---

## 3. Target Architecture Map for Upcoming Upgrades

```text
elliott/
├── ROADMAP.md                     # Engineering milestones & v1.1.0+ architectural plan
├── pyproject.toml                 # [v1.1.0] Dynamic version sync & [tool.elliott] config schema
├── .pre-commit-hooks.yaml         # [v1.1.0] Native pre-commit hook definition
├── elliott/
│   ├── domain/
│   │   ├── models.py              # [v1.1.0] AuditConfig & SARIF finding data contracts
│   │   └── config_loader.py       # [v1.1.0] Zero-dependency tomllib (.elliott.toml) parser
│   ├── static/
│   │   ├── taint.py               # [v1.1.0] FastAPI/Flask sources & Path/YAML sinks
│   │   └── tracks.py              # [v1.1.0] Configurable layer rules & thresholds
│   ├── dynamic/
│   │   └── mutator.py             # [v1.1.0] Exception-block & async AST mutation classes
│   └── interfaces/
│       ├── cli.py                 # [v1.1.0] --sarif & --config CLI flags
│       └── sarif_formatter.py     # [v1.1.0] SARIF 2.1.0 JSON serializer
└── tests/
    └── test_elliott_suite.py      # [v1.1.0] Verification tests for config, SARIF & new taint rules
```

---

## 4. Engineering Policy

- **Zero External Runtime Dependencies:** Every planned upgrade in `v1.1.0` and `v2.0.0` will continue using Python's built-in standard library (`ast`, `tomllib`, `json`, `pathlib`) with zero third-party packages.
- **Strict Verification Gate:** No feature is merged into `main` without passing all 4 audit tracks, CodeQL security checks, and unit tests.
