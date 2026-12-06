# elliott

A lightweight Python 3.11+ static checker, taint tracker, and test runner built using only the standard library.

**Documentation & Downloads:** [Open Official Website](https://aysy46358-droid.github.io/elliott/)

## Features

- **Static checks:** Detects mutable defaults, incomplete `__eq__`/`__hash__` pairs, circular imports (Tarjan SCC), and functions with cyclomatic complexity above 14.
- **Taint & secret scanning:** Traces untrusted inputs across files to SQL, shell, or network sinks, and flags high-entropy strings or unignored `.env`/`.db` files.
- **Boundary fuzzing:** Calls functions with edge-case inputs (`0`, `-1`, `""`, `None`, `[]`) to catch hidden crashes.
- **Mutation testing:** Modifies AST nodes in an isolated temporary directory to verify test suite coverage.

## Quick Start

```bash
git clone https://github.com/aysy46358-droid/elliott.git
cd elliott
python3 -m elliott.cli audit . --reveal
```

## Example Output

```text
[Track 1: Python Data Model & Type Contracts] -> PASS
[Track 2: Standard Library, Secrets & Safety] -> PASS
[Track 3: Algorithmic Complexity & Time Budget] -> PASS
[Track 4: Classic Patterns, Layer Isolation & Zero-Mock] -> PASS
```

## Commands

- `elliott audit <path> [--reveal] [--json]` — Run all four static analysis tracks.
- `elliott fuzz <target>` — Fuzz functions with boundary inputs.
- `elliott mutate <target> [--limit N]` — Run AST mutation testing against your tests.
- `elliott secrets <path>` — Scan for exposed tokens and unignored sensitive files.
- `elliott tree <path>` / `imports <path>` / `inspect <file>` / `profile <file> <func>` — Inspection utilities.

## Project Structure

```text
elliott/
├── docs/              # Documentation & download portal (GitHub Pages)
├── elliott/
│   ├── domain/        # Immutable data models
│   ├── static/        # AST checks, taint tracker & Tarjan SCC
│   ├── dynamic/       # Runtime profiler, fuzzer & AST mutator
│   └── interfaces/    # CLI entrypoint & output formatters
├── tests/             # Automated verification suite
├── ROADMAP.md         # Planned upgrades (v1.1.0+)
└── LICENSE            # MIT License
```

## Limitations

- Analyzes Python (`.py`) files only.
- Skips functions invoking file deletion or network operations during fuzzing.
- Runs locally with zero third-party dependencies and zero network calls.

## License

MIT License — Copyright (c) 2026 Ahmad Salman Issa. See [LICENSE](LICENSE) and [ROADMAP.md](ROADMAP.md).
