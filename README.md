# ELLIOTT — Autonomous Code Control, AST Taint/Mutation & 4-Track Verification Engine

Standalone pure-Python 3.11+ verification & repository control CLI (`elliott`) with zero third-party runtime dependencies.

## Capabilities & CLI Commands
- `elliott audit <path> [--reveal]`: Runs all 4 blind verification tracks with time budgets, AST taint analysis, layer/GodClass checks, and exact remediation steps.
- `elliott mutate <file_or_dir> [--limit N]`: Auto-discovers `pytest`/`unittest` across any test layout, runs sandbox AST mutation testing (`==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `bool`), and rejects zero-mutant false passes.
- `elliott inspect <file.py>` / `elliott profile <file.py> <func> [json_args...]`: Profiles latency (`ms`), peak memory (`KB`), exact input/output types, and raw Python `Traceback` + remediation.
- `elliott tree <path>` / `elliott lines <file.py>` / `elliott imports <path>` / `elliott secrets <path>`: Full repository tree explorer, numbered line reader, import graph, and Shannon-entropy secret isolator.
