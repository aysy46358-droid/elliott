import ast
import time
from dataclasses import dataclass
from pathlib import Path

from elliott.explorer import scan_secrets_and_entropy
from elliott.taint import scan_project_taint_and_dead_code

FORBIDDEN_MOCKS = frozenset({"unittest.mock", "mock", "pytest_mock"})
UNSAFE_STDLIB = frozenset({"pickle", "cPickle", "marshal", "shelve"})
UI_LAYER_DIRS = frozenset({"handlers", "views", "keyboards", "webapp"})
DECISION_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp, ast.BoolOp, ast.comprehension)


@dataclass(frozen=True)
class TrackVerdict:
    track_id: int
    track_name: str
    plan_summary: str
    algorithm_spec: str
    passed: bool
    status: str
    elapsed_ms: float
    time_budget_ms: float
    blind_mode: bool
    violations: list[str]
    remediation_steps: list[str]


def _scaled_budget(base_ms: float, file_count: int) -> float:
    return round(base_ms + (file_count * 30.0), 1)


def _make_verdict(tid: int, name: str, plan: str, algo: str, elapsed: float, budget: float, blind: bool, violations: list[str], fixes: list[str]) -> TrackVerdict:
    if violations:
        return TrackVerdict(tid, name, plan, algo, False, "FAIL", elapsed, budget, blind, violations, fixes)
    if elapsed > budget:
        return TrackVerdict(tid, name, plan, algo, True, "SLOW", elapsed, budget, blind, [f"Code valid, but audit exceeded budget ({elapsed}ms > {budget}ms)"], ["Pass --timeout <ms> on large repositories."])
    return TrackVerdict(tid, name, plan, algo, True, "PASS", elapsed, budget, blind, [], [])

def _py_files(root: Path) -> list[Path]:
    ignored = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "data", "build", "dist"}
    return sorted(p for p in root.rglob("*.py") if not any(part in ignored or part.endswith(".egg-info") for part in p.relative_to(root).parts))


def _check_class_eq_hash(node: ast.ClassDef, rel: Path) -> str | None:
    methods = {n.name for n in node.body if isinstance(n, ast.FunctionDef)}
    if "__eq__" not in methods or "__hash__" in methods:
        return None
    for d in node.decorator_list:
        if isinstance(d, ast.Call) and getattr(d.func, "id", "") == "dataclass" and any(kw.arg == "frozen" and getattr(kw.value, "value", False) is True for kw in d.keywords):
            return None
    return f"{rel}:{node.lineno} Class '{node.name}' defines __eq__ without __hash__"


def _scan_data_model_tree(tree: ast.AST, rel: Path) -> list[str]:
    issues: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and any(isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in node.args.defaults):
            issues.append(f"{rel}:{node.lineno} Mutable default arg in '{node.name}'")
        elif isinstance(node, ast.ClassDef) and (msg := _check_class_eq_hash(node, rel)):
            issues.append(msg)
    return issues


def run_track_1_data_model(root: Path, budget_ms: float = 1500.0, blind: bool = True) -> TrackVerdict:
    t0, violations = time.perf_counter_ns(), []
    for f in _py_files(root):
        rel = f.relative_to(root)
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            violations.extend(_scan_data_model_tree(tree, rel))
        except SyntaxError as exc:
            violations.append(f"{rel}:{exc.lineno} SyntaxError: {exc.msg}")
    elapsed = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    fixes = ["Use `None` instead of mutable defaults and define `__hash__` or `@dataclass(frozen=True)` with `__eq__`."] if violations else []
    return _make_verdict(1, "Python Data Model & Type Contracts", "Verify AST, dunder contracts (__eq__/__hash__), & immutable defaults.", "AST Single-Pass Visitor O(N)", elapsed, _scaled_budget(budget_ms, len(_py_files(root))), blind, violations, fixes)


def _scan_unsafe_call(node: ast.Call, rel: Path) -> str | None:
    if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
        return f"{rel}:{node.lineno} Unsafe dynamic call '{node.func.id}'"
    if any(kw.arg == "shell" and getattr(kw.value, "value", False) is True for kw in node.keywords):
        return f"{rel}:{node.lineno} Unsafe subprocess 'shell=True'"
    return None


def _scan_unsafe(node: ast.AST, rel: Path) -> str | None:
    if isinstance(node, ast.ExceptHandler) and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
        return f"{rel}:{node.lineno} Silent failure (except: pass)"
    if isinstance(node, ast.Import) and any(a.name in UNSAFE_STDLIB for a in node.names):
        return f"{rel}:{node.lineno} Unsafe stdlib module"
    if isinstance(node, ast.ImportFrom) and node.module in UNSAFE_STDLIB:
        return f"{rel}:{node.lineno} Unsafe stdlib module '{node.module}'"
    if isinstance(node, ast.Call):
        return _scan_unsafe_call(node, rel)
    return None


def run_track_2_stdlib_purity(root: Path, budget_ms: float = 1500.0, blind: bool = True) -> TrackVerdict:
    files = _py_files(root)
    t0, violations = time.perf_counter_ns(), scan_secrets_and_entropy(root) + scan_project_taint_and_dead_code(root, files)
    for f in files:
        rel = f.relative_to(root)
        if "tests" in rel.parts:
            continue
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            violations.extend(issue for node in ast.walk(tree) if (issue := _scan_unsafe(node, rel)))
        except SyntaxError:
            continue
    elapsed = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    fixes = ["Move secrets to `.env`, replace `pickle`/`eval` with `json`, and log exceptions explicitly."] if violations else []
    return _make_verdict(2, "Standard Library, Secrets & Safety", "Isolate secrets, cross-file taint, dead code & unsafe calls.", "Cross-File Taint + Entropy Audit O(N)", elapsed, _scaled_budget(budget_ms, len(files)), blind, violations, fixes)


def run_track_3_complexity(root: Path, max_cc: int = 14, budget_ms: float = 2000.0, blind: bool = True) -> TrackVerdict:
    t0, violations = time.perf_counter_ns(), []
    for f in _py_files(root):
        rel = f.relative_to(root)
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cc = 1 + sum((len(s.values) - 1 if isinstance(s, ast.BoolOp) else 1) for s in ast.walk(node) if isinstance(s, DECISION_NODES))
                if cc > max_cc:
                    violations.append(f"{rel}:{node.lineno} '{node.name}' CC={cc} > {max_cc}")
    elapsed = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    fixes = [f"Split functions with CC > {max_cc} into focused single-responsibility helpers."] if violations else []
    return _make_verdict(3, "Algorithmic Complexity & Time Budget", f"Bound McCabe CC <= {max_cc} within scaled time budget.", "McCabe Branch Counting O(N)", elapsed, _scaled_budget(budget_ms, len(_py_files(root))), blind, violations, fixes)


def _detect_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    idx, indices, lowlink, stack, on_stack, cycles = 0, {}, {}, [], set(), []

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


def _check_import_target(name: str, ln: int, rel: Path, in_ui: bool) -> list[str]:
    issues: list[str] = []
    if name in FORBIDDEN_MOCKS:
        issues.append(f"{rel}:{ln} Forbidden mock '{name}'")
    if in_ui and (name == "sqlite3" or name.startswith("repositories")):
        issues.append(f"{rel}:{ln} Layer breach: UI imports '{name}' directly")
    return issues


def _audit_arch(tree: ast.AST, rel: Path, mod: str, graph: dict[str, set[str]]) -> list[str]:
    issues: list[str] = []
    in_ui = bool(rel.parts and rel.parts[0] in UI_LAYER_DIRS)
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            pub = [n for n in node.body if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")]
            if len(pub) > 12:
                issues.append(f"{rel}:{node.lineno} God Class '{node.name}' ({len(pub)} public methods > 12)")
        elif isinstance(node, ast.Import):
            for a in node.names:
                issues.extend(_check_import_target(a.name, node.lineno, rel, in_ui))
                graph[mod].add(a.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            issues.extend(_check_import_target(node.module, node.lineno, rel, in_ui))
            graph[mod].add(node.module)
    return issues


def run_track_4_patterns_and_zero_mock(root: Path, budget_ms: float = 2000.0, blind: bool = True) -> TrackVerdict:
    t0, violations, graph = time.perf_counter_ns(), [], {}
    for f in _py_files(root):
        rel = f.relative_to(root)
        mod = ".".join(rel.with_suffix("").parts)
        graph.setdefault(mod, set())
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
            violations.extend(_audit_arch(tree, rel, mod, graph))
        except SyntaxError:
            continue
    violations.extend(f"Circular import cycle: {' <-> '.join(c)}" for c in _detect_cycles(graph))
    elapsed = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    fixes = ["Route UI data access through `services/` (Repository Pattern), split God Classes (>12 methods), and break import cycles."] if violations else []
    return _make_verdict(4, "Classic Patterns, Layer Isolation & Zero-Mock", "Enforce Repository Pattern, SRP (no God Classes), Tarjan SCC & Zero-Mock.", "Tarjan SCC + Layered Graph Audit O(V+E)", elapsed, _scaled_budget(budget_ms, len(_py_files(root))), blind, violations, fixes)


def run_all_tracks(root: Path, blind: bool = True) -> list[TrackVerdict]:
    return [run_track_1_data_model(root, blind=blind), run_track_2_stdlib_purity(root, blind=blind), run_track_3_complexity(root, blind=blind), run_track_4_patterns_and_zero_mock(root, blind=blind)]
