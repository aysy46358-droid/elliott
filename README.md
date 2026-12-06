# ELLIOTT — Autonomous Code Control, Cross-File Taint, Dynamic Fuzzing & 8-Class Mutation Engine

**Official Website & Download Portal:** [https://aysy46358-droid.github.io/elliott/](https://aysy46358-droid.github.io/elliott/)

**ELLIOTT** (`elliott`) is a standalone, pure-Python 3.11+ static analysis, runtime fuzzing, and AST mutation verification engine with **zero third-party runtime dependencies**. It works 100% offline across Android (Termux), Linux, macOS, Windows, and CI/CD pipelines.

---

## 1. Why ELLIOTT? (Core Philosophy)
- **Deterministic & Zero-Guesswork:** Every check relies on Python's native `ast` parser, graph theory (Tarjan SCC), McCabe Cyclomatic Complexity, and Shannon Entropy—never LLM heuristics.
- **Anti-Reward-Hacking (Blind Mode):** By default (`blind_mode=True`), `elliott audit` masks exact line numbers so autonomous coding agents cannot game fixes without understanding root causes. Humans or CI pass `--reveal` to inspect exact lines and remediation steps.
- **Zero-Dependency Portability:** Runs anywhere Python 3.11+ exists without `pip install` or internet access.

---

## 2. Layered Architecture & Project Tree
ELLIOTT enforces strict separation of concerns across four isolated layers:

```text
elliott/
├── docs/
│   └── index.html                 # Official GitHub Pages documentation & download portal
├── LICENSE                        # MIT Open-Source License
├── .gitignore                     # Git ignore rules for build/cache artifacts
├── pyproject.toml                 # Package metadata & CLI entry point
├── README.md                      # Complete engineering manual
├── ROADMAP.md                     # Future releases & v1.1.0+ engineering roadmap
├── elliott/
│   ├── __init__.py
│   ├── cli.py                     # Backward-compatible CLI entrypoint wrapper
│   ├── domain/
│   │   ├── __init__.py
│   │   └── models.py              # Immutable frozen dataclasses (TrackVerdict, ExecutionReport, MutationReport)
│   ├── static/
│   │   ├── __init__.py
│   │   ├── explorer.py            # Directory tree, numbered line reader, import map & Shannon-entropy secret scanner
│   │   ├── taint.py               # Cross-file inter-procedural taint tracker & unreachable dead-code detector
│   │   └── tracks.py              # 4-track verification engine, scaled budgets (PASS/SLOW/FAIL), Tarjan SCC & layer rules
│   ├── dynamic/
│   │   ├── __init__.py
│   │   ├── profiler.py            # Latency (ms), peak memory (KB), exact I/O types & raw Python Traceback + remediation
│   │   ├── fuzzer.py              # Side-effect-guarded dynamic runtime fuzzer (sync & async def)
│   │   └── mutator.py             # 8-class sandbox AST mutation engine with automatic pytest/unittest discovery
│   └── interfaces/
│       ├── __init__.py
│       └── cli.py                 # CLI router & human/JSON formatters
└── tests/
    └── test_elliott_suite.py      # End-to-end verification suite (12 tests, 92% coverage)
```

---

## 3. Installation, Offline Usage & Repository Branch (`main`)
All stable releases of ELLIOTT reside on the primary **`main`** branch.
```bash
# Option 1: Install Pre-Built Release Packages (Desktop / Laptop: Windows, macOS, Linux)
# Download elliott-0.0.0-py3-none-any.whl (ready-to-install wheel) or elliott-0.0.0.tar.gz (source archive) from Releases:
pip install elliott-0.0.0-py3-none-any.whl

# Option 2: Editable install from source (offline)
pip install --no-build-isolation --no-deps -e /path/to/elliott

# Android / Termux & Minimal Environments (without setuptools):
# Option A: Direct execution with zero installation
PYTHONPATH=/path/to/elliott python3 -m elliott.cli audit /path/to/project --reveal

# Option B: Create a direct CLI launcher inside your active venv
printf "#!/usr/bin/env sh\nPYTHONPATH=/path/to/elliott exec python3 -m elliott.interfaces.cli \"\$@\"\n" > "$VIRTUAL_ENV/bin/elliott" && chmod +x "$VIRTUAL_ENV/bin/elliott"
```

---

## 4. CLI Commands Guide (Why, When & How)

| Command | Why & When to Use | Example |
| :--- | :--- | :--- |
| `elliott audit <path> [--reveal] [--json]` | Run all 4 static/architectural/security tracks before committing or merging. Use `--reveal` to see line numbers and fixes; use `--json` for CI pipelines. | `elliott audit . --reveal` |
| `elliott fuzz <file_or_dir>` | Inject boundary & adversarial inputs (`0`, `-1`, `""`, SQLi payloads, `None`, `[]`) into pure top-level functions and auto-instantiated class methods (`sync` and `async def`) to catch hidden runtime crashes. | `elliott fuzz services/calc.py` |
| `elliott mutate <file_or_dir> [--limit N]` | Verify that your test suite actually catches bugs. Mutates operators, logic, boundaries, returns, and statements in an isolated temp copy. | `elliott mutate services/ --limit 5` |
| `elliott inspect <file.py>` | Fast AST syntax check returning exact `SyntaxError` traceback and fix guidance. | `elliott inspect bot.py` |
| `elliott profile <file.py> <func> [json_args...]` | Measure wall-clock latency (`ms`), peak RAM (`KB`), exact argument/return types, and raw `Traceback` on failure. | `elliott profile calc.py add '[2, 3]'` |
| `elliott tree <path>` | Visualize the full repository structure with file sizes. | `elliott tree .` |
| `elliott lines <file.py>` | Print source code with exact line numbers for code review. | `elliott lines handlers/start.py` |
| `elliott imports <path>` | Export a JSON dependency graph showing which modules import which. | `elliott imports .` |
| `elliott secrets <path>` | Scan for exposed high-entropy tokens (`H > 4.5`), API keys, and `.env`/`.db`/`.pem` files not protected by `.gitignore`. | `elliott secrets .` |

---

## 5. Verdict Statuses & Exit Codes

| Status | Exit Code | Meaning |
| :--- | :---: | :--- |
| **`PASS`** | `0` | All tracks passed with zero violations within the scaled time budget (`1000ms + 30ms * file_count`). |
| **`SLOW`** | `0` | Code is valid with **zero defects**, but execution exceeded the scaled time budget due to large repository size or CPU speed. |
| **`FAIL`** | `1` | One or more real architectural, security, complexity, mutation, or runtime crash violations were detected. |
| **Usage / Input Error** | `2` | Invalid CLI arguments, missing target path, or non-callable target function. |

---

## 6. Verification Tracks & Error Catalog
1. **Track 1 — Python Data Model & Type Contracts:**
   - Rejects mutable default arguments (`def f(x=[])` or `x={}`) -> *Fix: default to `None` and initialize inside the function.*
   - Rejects classes defining `__eq__` without `__hash__` -> *Fix: define `__hash__` or use `@dataclass(frozen=True)`.*
2. **Track 2 — Security, Cross-File Taint & Dead Code:**
   - Traces dynamic strings (`f-strings`, `+`, `%`, `.format()`) across multiple files/functions into dangerous SQL, shell, or outbound network sinks (`execute()`, `executemany()`, `executescript()`, `subprocess.run()`, `os.system()`, `os.popen()`, `post()`, `put()`, `send()`, `sendall()`, `urlopen()`).
   - Flags unreachable statements written after `return` or `raise`.
   - Blocks unsafe stdlib modules/calls (`pickle`, `marshal`, `shelve`, `eval`, `exec`, `shell=True`) and silent exception swallowing (`except: pass`).
   - Isolates exposed high-entropy secrets (`H > 4.5`) and `.env`/`.db`/`.sqlite`/`.pem`/`.jks` files not ignored in `.gitignore`.
3. **Track 3 — Algorithmic Complexity & Scaled Time Budget:**
   - Flags functions exceeding McCabe Cyclomatic Complexity `CC > 14` -> *Fix: split into focused single-responsibility helpers.*
4. **Track 4 — Classic Patterns, Layer Isolation & Zero-Mock:**
   - Enforces the Repository Pattern: UI/handler layers (`handlers/`, `views/`, `keyboards/`, `webapp/`) cannot import `sqlite3` or `repositories` directly without going through `services/`.
   - Flags God Classes (`> 12` public methods).
   - Detects circular import cycles via Tarjan's Strongly Connected Components algorithm (`O(V+E)`).
   - Blocks mock libraries (`unittest.mock`, `mock`, `pytest_mock`).

---

## 7. Strengths vs. Limitations (Honest Trade-Offs)

### Strengths
- **Zero Third-Party Dependencies:** Runs purely on the Python 3.11+ standard library with no external package requirements.
- **Cross-File Taint & 8-Class Mutation:** Catches multi-file injection flows and weak test suites (`assert True` or `0 mutants` fail automatically).
- **Safe Sandbox Isolation:** Mutation testing runs on an isolated temporary copy and never modifies your working tree.

### Limitations & Scope Boundaries
- **Python Source Only (`.py`):** AST, taint, fuzzing, and mutation engines analyze Python files only (though `tree` and `secrets` inspect all project files).
- **Unbounded Intra-Project Taint Scope:** Cross-file taint uses fixed-point call-graph resolution across **any number of chained project files** until reaching SQL/Shell or outbound network sinks (`post`, `put`, `send`, `urlopen`). External remote servers remain black-box boundaries.
- **Top-Level Import Guard & Python Import Semantics:** `elliott fuzz` pre-scans the AST and aborts with `UnsafeTopLevelImport` if top-level calls exist outside `if __name__ == "__main__":`. However, transitive third-party imports still execute on import per Python language semantics.
- **Class Instantiation Scope in Fuzzing:** `elliott fuzz` automatically instantiates classes whose `__init__` requires zero arguments, primitive types (`int`, `float`, `str`, `bool`, `list`, `dict`), or simple local classes (depth <= 1). Classes requiring external connections, unannotated parameters, or complex third-party objects are safely skipped rather than mocked.
- **Declared Checksums vs. Secrets:** Standard hex digests (`32/40/64/128` hex chars) labeled with `sha256`, `md5`, `sha1`, `checksum`, or `digest` are whitelisted to prevent false positives.

---

## 8. Warnings & Operational Caveats
- **Warning 1 — Mutation Time Cost on Large Repositories:** Running `elliott mutate .` without `--limit` mutates every Python file and runs your test suite once per mutant (`N_files * up to 10 mutants`). On large repositories, target specific modules (`elliott mutate path/to/file.py`) or pass `--limit 10`.
- **Warning 2 — Fuzzing Side-Effect Guard:** `elliott fuzz` automatically skips functions calling `remove`, `unlink`, `rmtree`, `system`, `popen`, `run`, `connect`, or `urlopen`, **but** custom wrapper functions writing to disk should not be fuzzed on production directories.
- **Warning 3 — Blind Mode Default:** Running `elliott audit .` without `--reveal` hides line numbers intentionally. Always pass `--reveal` during human debugging.

---

## 9. Generic Git Hook & CI/CD Integration
Any repository can enforce ELLIOTT automatically before commits or inside GitHub Actions:

```bash
# .git/hooks/pre-commit
#!/usr/bin/env sh
elliott audit . || exit 1
```

```yaml
# .github/workflows/elliott.yml
name: ELLIOTT Verification
on: [push, pull_request]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.11"
      - run: PYTHONPATH=/path/to/elliott python -m elliott.cli audit . --reveal --json
```

---

### Automated CI & Security Auditing
- **GitHub Actions CI (`.github/workflows/ci.yml`):** Executes the 12-test verification suite and `elliott audit elliott --reveal` across Python 3.11 and 3.12 on every push and pull request.
- **CodeQL Static Security Scanning:** Enabled on `main` to verify zero high-severity alerts and ensure artifact metadata output (`audit_exposed_artifacts`) emits redacted file/line diagnostics without raw secret logging.

## 10. Acceptable Use Policy
- **Authorized Repositories Only:** ELLIOTT is engineered for static verification, mutation testing, and local runtime fuzzing of codebases you own or have explicit authorization to audit.
- **No Remote Exploitation:** The runtime fuzzer executes local Python callables only and must not be adapted to send adversarial payloads against external networks or third-party services.

---

## 11. Privacy & Local-Only Data Policy
- **Zero Telemetry & Zero Network Calls:** ELLIOTT performs 100% of its AST parsing, secret scanning, fuzzing, and mutation testing locally on your machine. It transmits no source code, file paths, metrics, or detected secrets to any external server.
- **Temporary Sandbox Cleanup:** During `elliott mutate`, source files are copied into an OS-managed `TemporaryDirectory` that is deleted automatically immediately after the run finishes.

---

## 12. License
This project is licensed under the **MIT License** — see the [`LICENSE`](LICENSE) file for full legal terms and liability disclaimer.
