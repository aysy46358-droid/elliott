import ast
from pathlib import Path

DANGEROUS_SINKS = frozenset({"execute", "executemany", "executescript", "system", "popen", "run", "Popen"})


def _is_dynamic_string(node: ast.AST) -> bool:
    is_fmt = isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
    is_concat = isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod))
    return isinstance(node, ast.JoinedStr) or is_concat or is_fmt


def scan_taint_flows(tree: ast.AST, rel: Path) -> list[str]:
    tainted_vars: set[str] = set()
    issues: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_dynamic_string(node.value):
            tainted_vars.update(t.id for t in node.targets if isinstance(t, ast.Name))
        if isinstance(node, ast.Call) and node.args:
            fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if fn in DANGEROUS_SINKS:
                arg0 = node.args[0]
                if _is_dynamic_string(arg0):
                    issues.append(f"{rel}:{node.lineno} Taint flow: dynamic string passed directly to '{fn}()'")
                elif isinstance(arg0, ast.Name) and arg0.id in tainted_vars:
                    issues.append(f"{rel}:{node.lineno} Taint flow: tainted variable '{arg0.id}' passed to '{fn}()'")
    return issues
