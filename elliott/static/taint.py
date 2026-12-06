import ast
from pathlib import Path

DANGEROUS_SINKS = frozenset({"execute", "executemany", "executescript", "system", "popen", "run", "Popen", "post", "put", "send", "sendall", "urlopen"})


def _is_dynamic_string(node: ast.AST) -> bool:
    is_fmt = isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
    is_concat = isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod))
    return isinstance(node, ast.JoinedStr) or is_concat or is_fmt


def scan_dead_code(tree: ast.AST, rel: Path) -> list[str]:
    issues: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.If, ast.For, ast.While)):
            for idx, stmt in enumerate(node.body[:-1]):
                if isinstance(stmt, (ast.Return, ast.Raise)):
                    issues.append(f"{rel}:{node.body[idx + 1].lineno} Unreachable dead code after '{type(stmt).__name__.lower()}'")
                    break
    return issues


def _assign_origin(val: ast.AST, rel: Path, ln: int, ext_funcs: dict[str, str]) -> str:
    if _is_dynamic_string(val):
        return f"{rel}:{ln}"
    if isinstance(val, ast.Call):
        cname = val.func.attr if isinstance(val.func, ast.Attribute) else getattr(val.func, "id", "")
        if cname in ext_funcs:
            return f"{ext_funcs[cname]} -> {rel}:{ln}"
    return ""


def scan_taint_flows(tree: ast.AST, rel: Path, tainted_callables: dict[str, str] | None = None) -> list[str]:
    ext_funcs, tainted_vars, issues = tainted_callables or {}, {}, []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and (orig := _assign_origin(node.value, rel, node.lineno, ext_funcs)):
            tainted_vars.update({t.id: orig for t in node.targets if isinstance(t, ast.Name)})
        elif isinstance(node, ast.Call) and node.args:
            fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if fn in DANGEROUS_SINKS and _is_dynamic_string(node.args[0]):
                issues.append(f"{rel}:{node.lineno} Taint flow: dynamic string passed directly to '{fn}()'")
            elif fn in DANGEROUS_SINKS and isinstance(node.args[0], ast.Name) and node.args[0].id in tainted_vars:
                issues.append(f"{tainted_vars[node.args[0].id]} -> {rel}:{node.lineno} Cross-file taint into '{fn}()'")
    return issues


def _extract_return_taint(node: ast.FunctionDef | ast.AsyncFunctionDef, rel: Path, tainted_funcs: dict[str, str]) -> str:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Return) and sub.value is not None:
            if _is_dynamic_string(sub.value):
                return f"{rel}:{node.lineno}:{node.name}()"
            if isinstance(sub.value, ast.Call):
                callee = sub.value.func.attr if isinstance(sub.value.func, ast.Attribute) else getattr(sub.value.func, "id", "")
                if callee in tainted_funcs:
                    return f"{tainted_funcs[callee]} -> {rel}:{node.lineno}:{node.name}()"
    return ""


def _collect_tainted_callables(trees: list[tuple[Path, ast.AST]]) -> dict[str, str]:
    tainted_funcs: dict[str, str] = {}
    while True:
        changed = False
        for rel, tree in trees:
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name not in tainted_funcs and (origin := _extract_return_taint(node, rel, tainted_funcs)):
                        tainted_funcs[node.name] = origin
                        changed = True
        if not changed:
            break
    return tainted_funcs


def scan_project_taint_and_dead_code(root: Path, py_files: list[Path]) -> list[str]:
    trees: list[tuple[Path, ast.AST]] = []
    for f in py_files:
        rel = f.relative_to(root)
        if "tests" not in rel.parts:
            try:
                trees.append((rel, ast.parse(f.read_text(encoding="utf-8"), filename=str(f))))
            except SyntaxError:
                continue
    tainted_callables = _collect_tainted_callables(trees)
    return [item for rel, tree in trees for item in (scan_dead_code(tree, rel) + scan_taint_flows(tree, rel, tainted_callables))]
