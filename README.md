# ELLIOTT — Autonomous Code Control, Cross-File Taint, Dynamic Fuzzing & 8-Class Mutation Engine

Standalone pure-Python 3.11+ verification & repository control CLI (`elliott`) with zero third-party runtime dependencies.

## CLI Commands
- `elliott audit <path> [--reveal] [--json]`: Runs all 4 tracks with scaled time budgets (`PASS` / `SLOW` / `FAIL`), cross-file taint tracking, dead-code detection, layer/GodClass checks, and remediation steps.
- `elliott fuzz <file_or_dir>`: Runs side-effect-guarded dynamic runtime fuzzing (sync & `async def`) with boundary/adversarial payloads and outputs raw Python `Traceback` + fixes.
- `elliott mutate <file_or_dir> [--limit N]`: Auto-discovers `pytest`/`unittest` across any test layout and runs 8-class sandbox AST mutation testing.
- `elliott inspect <file.py>` / `elliott profile <file.py> <func> [json_args...]`: Profiles latency (`ms`), peak memory (`KB`), exact types, and raw `Traceback` + fixes.
- `elliott tree <path>` / `elliott lines <file.py>` / `elliott imports <path>` / `elliott secrets <path>`: Repository tree, line reader, import graph, and Shannon-entropy secret isolator.
