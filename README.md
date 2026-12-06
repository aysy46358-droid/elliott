# ELLIOTT — Blind Code Audit, AST Mutation & 4-Track Verification Engine

Standalone pure-Python 3.11+ static & runtime verification engine (`elliott`) built for auditing Python repositories without external runtime dependencies.

## Architecture
- `elliott/profiler.py`: Runtime execution timer, `tracemalloc` peak memory tracker, exact input/output data-type inspector, and raw Python `Traceback` extractor.
- `elliott/mutator.py`: Isolated sandbox AST mutation testing engine (`==`, `!=`, `<`, `<=`, `>`, `>=`, `bool`) to detect weak/tautological tests.
- `elliott/tracks.py`: 4 blind verification tracks with strict time budgets (`Python Data Model`, `Standard Library & Execution Safety`, `McCabe Complexity`, `Tarjan SCC Cycle Detection & Zero-Mock`).
- `elliott/cli.py`: Global CLI (`elliott [audit|tracks|mutate|inspect|profile] <path>`).
- `tests/test_elliott_suite.py`: White-box, black-box, raw traceback, cycle detection, and strong-vs-weak mutation tests.
