import ast
import time
from dataclasses import dataclass
from pathlib import Path

FORBIDDEN_MOCKS = frozenset({"unittest.mock", "mock", "pytest_mock"})
DECISION_NODES = (
    ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
    ast.With, ast.AsyncWith, ast.IfExp, ast.BoolOp, ast.comprehension,
)


@dataclass(frozen=True)
class TrackVerdict:
    track_id: int
    track_name: str
    plan_summary: str
    algorithm_spec: str
    passed: bool
    elapsed_ms: float
    time_budget_ms: float
    blind_mode: bool
    violations: list[str]


def _iter_py_files(root: Path) -> list[Path]:
    ignored = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "data", "build", "dist"}
    return sorted(
        p for p in root.rglob("*.py")
        if not any(part in ignored or part.endswith(".egg-info") for part in p.relative_to(root).parts)
    )


def _calc_cc(node: ast.AST) -> int:
    return 1 + sum(
        (len(sub.values) - 1 if isinstance(sub, ast.BoolOp) else 1)
        for sub in ast.walk(node)
        if isinstance(sub, DECISION_NODES)
    )


def _check_class_data_model(cls_node: ast.ClassDef, rel: Path) -> list[str]:
    issues: list[str] = []
    methods = {n.name for n in cls_node.body if isinstance(n, ast.FunctionDef)}
    if "__eq__" in methods and "__hash__" not in methods:
        is_frozen_dc = any(
            isinstance(d, ast.Call) and getattr(d.func, "id", "") == "dataclass"
            and any(kw.arg == "frozen" and getattr(kw.value, "value", False) is True for kw in d.keywords)
            for d in cls_node.decorator_list
        )
        if not is_frozen_dc:
            issues.append(f"{rel}:{cls_node.lineno} Class '{cls_node.name}' defines __eq__ without __hash__ (Data Model contract)")
    return issues


def run_track_1_data_model(root: Path, budget_ms: float = 1500.0, blind: bool = True) -> TrackVerdict:
    t0 = time.perf_counter_ns()
    violations: list[str] = []
    for f in _iter_py_files(root):
        rel = f.relative_to(root)
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
        except SyntaxError as exc:
            violations.append(f"{rel}:{exc.lineno} SyntaxError: {exc.msg}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and any(
                isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in node.args.defaults
            ):
                violations.append(f"{rel}:{node.lineno} Mutable default arg in '{node.name}'")
            elif isinstance(node, ast.ClassDef):
                violations.extend(_check_class_data_model(node, rel))
    elapsed = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    if elapsed > budget_ms:
        violations.append(f"Time budget exceeded: {elapsed}ms > {budget_ms}ms")
    return TrackVerdict(1, "Python Data Model & Terminology Contracts", "Verify AST, dunder contracts (__eq__/__hash__), & immutable defaults.", "AST Single-Pass Visitor O(N)", not violations, elapsed, budget_ms, blind, violations)


def run_track_2_stdlib_purity(root: Path, budget_ms: float = 1500.0, blind: bool = True) -> TrackVerdict:
    t0 = time.perf_counter_ns()
    violations: list[str] = []
    for f in _iter_py_files(root):
        if "tests" in f.parts:
            continue
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                violations.append(f"{f.relative_to(root)}:{node.lineno} Silent failure (except: pass)")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                violations.append(f"{f.relative_to(root)}:{node.lineno} Unsafe dynamic call '{node.func.id}'")
    elapsed = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    if elapsed > budget_ms:
        violations.append(f"Time budget exceeded: {elapsed}ms > {budget_ms}ms")
    return TrackVerdict(2, "Standard Library & Execution Safety", "Block silent except:pass and unsafe eval/exec calls.", "AST Control-Flow Audit O(N)", not violations, elapsed, budget_ms, blind, violations)


def run_track_3_complexity(root: Path, max_cc: int = 14, budget_ms: float = 2000.0, blind: bool = True) -> TrackVerdict:
    t0 = time.perf_counter_ns()
    violations: list[str] = []
    for f in _iter_py_files(root):
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cc = _calc_cc(node)
                if cc > max_cc:
                    violations.append(f"{f.relative_to(root)}:{node.lineno} '{node.name}' CC={cc} > {max_cc}")
    elapsed = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    if elapsed > budget_ms:
        violations.append(f"Time budget exceeded: {elapsed}ms > {budget_ms}ms")
    return TrackVerdict(3, "Algorithmic Complexity & Time Budget", f"Bound McCabe CC <= {max_cc} within strict time budget.", "McCabe Control-Flow Counting O(N)", not violations, elapsed, budget_ms, blind, violations)


def _detect_import_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    idx = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def visit(v: str) -> None:
        nonlocal idx
        indices[v] = lowlink[v] = idx
        idx += 1
        stack.append(v)
        on_stack.add(v)
        for w in graph.get(v, ()):
            if w not in indices:
                visit(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                cycles.append(comp)

    for node in graph:
        if node not in indices:
            visit(node)
    return cycles


def run_track_4_patterns_and_zero_mock(root: Path, budget_ms: float = 2000.0, blind: bool = True) -> TrackVerdict:
    t0 = time.perf_counter_ns()
    violations: list[str] = []
    dep_graph: dict[str, set[str]] = {}
    for f in _iter_py_files(root):
        rel = f.relative_to(root)
        mod_name = ".".join(rel.with_suffix("").parts)
        dep_graph.setdefault(mod_name, set())
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in FORBIDDEN_MOCKS:
                        violations.append(f"{rel}:{node.lineno} Forbidden mock '{a.name}'")
                    dep_graph[mod_name].add(a.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module in FORBIDDEN_MOCKS:
                    violations.append(f"{rel}:{node.lineno} Forbidden mock '{node.module}'")
                dep_graph[mod_name].add(node.module)
    for cycle in _detect_import_cycles(dep_graph):
        violations.append(f"Circular dependency cycle detected: {' <-> '.join(cycle)}")
    elapsed = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    if elapsed > budget_ms:
        violations.append(f"Time budget exceeded: {elapsed}ms > {budget_ms}ms")
    return TrackVerdict(4, "Classic Patterns, Cycles & Zero-Mock", "Enforce acyclic architecture (Tarjan SCC) & zero mocks.", "Tarjan Strongly Connected Components O(V+E)", not violations, elapsed, budget_ms, blind, violations)


def run_all_tracks(root: Path, blind: bool = True) -> list[TrackVerdict]:
    return [
        run_track_1_data_model(root, blind=blind),
        run_track_2_stdlib_purity(root, blind=blind),
        run_track_3_complexity(root, blind=blind),
        run_track_4_patterns_and_zero_mock(root, blind=blind),
    ]
