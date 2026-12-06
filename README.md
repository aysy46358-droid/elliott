# ELLIOTT — Autonomous Code Control, AST Mutation & 4-Track Verification Engine

Standalone pure-Python 3.11+ verification & repository control CLI (`elliott`) with zero third-party runtime dependencies.

## Capabilities & CLI Commands
- `elliott audit <path> [--reveal]`: Runs all 4 blind verification tracks with time budgets and engineering remediation steps.
- `elliott mutate <path>`: Runs isolated sandbox AST mutation testing (`==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `bool`) and rejects zero-mutant false passes.
- `elliott inspect <file.py>`: Checks syntax and outputs raw Python `Traceback` + exact remediation.
- `elliott profile <file.py> <func> [json_args...]`: Profiles runtime latency (`ms`), peak memory (`KB`), exact input/output data types, and raw `Traceback` + remediation.
- `elliott tree <path>` / `elliott lines <file.py>` / `elliott imports <path>` / `elliott secrets <path>`: Full repository tree explorer, numbered line reader, import dependency graph, and Shannon-entropy secret isolator.
