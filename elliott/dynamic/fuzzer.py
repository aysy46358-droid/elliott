import ast
import asyncio
import importlib.util
import inspect
from pathlib import Path
from typing import Any

from elliott.dynamic.profiler import profile_callable

UNSAFE_FUZZ_CALLS = frozenset({"remove", "unlink", "rmtree", "system", "popen", "run", "connect", "urlopen"})
FUZZ_PAYLOADS: dict[str, list[Any]] = {
    "int": [0, -1, 1, 10**9],
    "float": [0.0, -1.5, float("inf")],
    "str": ["", "   ", "مرحبا بالعالم 123", "' OR 1=1 --", "a" * 500],
    "list": [[], [None], [0, -1]],
    "dict": [{}, {"": None}],
    "bool": [True, False],
}


def find_unsafe_top_level_calls(tree: ast.Module) -> list[int]:
    unsafe_lines: list[int] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, ast.If) and "__name__" in ast.unparse(node.test):
            continue
        if any(isinstance(sub, ast.Call) for sub in ast.walk(node)):
            unsafe_lines.append(getattr(node, "lineno", 0))
    return unsafe_lines


def _is_pure_fuzz_target(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if func_node.name.startswith("_"):
        return False
    for sub in ast.walk(func_node):
        if isinstance(sub, ast.Call):
            cname = sub.func.attr if isinstance(sub.func, ast.Attribute) else getattr(sub.func, "id", "")
            if cname in UNSAFE_FUZZ_CALLS:
                return False
    return True


def _build_fuzz_vectors(fn: Any) -> list[list[Any]]:
    sig = inspect.signature(fn)
    params = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)]
    if not params:
        return [[]]
    per_param: list[list[Any]] = []
    for p in params:
        ann = getattr(p.annotation, "__name__", str(p.annotation)) if p.annotation is not inspect.Parameter.empty else ""
        per_param.append(FUZZ_PAYLOADS.get(ann, [0, "", [], None]))
    return [[vals[i % len(vals)] for vals in per_param] for i in range(4)]


def _invoke_sync_or_async(fn: Any, args: list[Any]) -> Any:
    return asyncio.run(fn(*args)) if inspect.iscoroutinefunction(fn) else fn(*args)


def _collect_callables(mod: Any, tree: ast.Module) -> list[tuple[str, Any]]:
    targets: list[tuple[str, Any]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_pure_fuzz_target(node):
            if callable(fn := getattr(mod, node.name, None)):
                targets.append((node.name, fn))
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            cls = getattr(mod, node.name, None)
            if isinstance(cls, type) and not inspect.signature(cls).parameters:
                inst = cls()
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_pure_fuzz_target(item) and callable(m := getattr(inst, item.name, None)):
                            targets.append((f"{node.name}.{item.name}", m))
    return targets


def fuzz_python_file(file_path: Path) -> list[dict[str, Any]]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    if unsafe_lines := find_unsafe_top_level_calls(tree):
        return [{"function": "<module>", "args": "[]", "error_type": "UnsafeTopLevelImport", "line": unsafe_lines[0], "source": "top-level call", "remediation": "Wrap top-level execution inside if __name__ == '__main__': before fuzzing.", "raw_traceback": ""}]
    spec = importlib.util.spec_from_file_location("elliott_fuzz_target", file_path)
    if not spec or not spec.loader:
        return []
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    crashes: list[dict[str, Any]] = []
    for label, fn in _collect_callables(mod, tree):
        for vec in _build_fuzz_vectors(fn):
            rep = profile_callable(_invoke_sync_or_async, fn, vec)
            if not rep.ok:
                crashes.append({"function": label, "args": repr(vec), "error_type": rep.error_type, "line": rep.error_line, "source": rep.error_source_line, "remediation": rep.remediation, "raw_traceback": rep.raw_traceback})
    return crashes
