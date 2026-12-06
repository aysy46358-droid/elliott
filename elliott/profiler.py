import linecache
import time
import traceback
import tracemalloc
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TRACKED_ERRORS = (
    TypeError, ValueError, KeyError, IndexError, ZeroDivisionError,
    RuntimeError, AttributeError, AssertionError, OSError, RecursionError,
)

REMEDIATION_GUIDE: dict[str, str] = {
    "SyntaxError": "Check missing colons ':', unmatched parentheses/brackets, or invalid indentation at the reported line.",
    "ZeroDivisionError": "Guard the divisor with an explicit check (e.g., `if divisor == 0: raise ValueError(...)` or fallback) before dividing.",
    "TypeError": "Verify argument types and counts using `isinstance()` or strict type annotations before calling the operation.",
    "KeyError": "Use `dict.get(key, default)` or check `if key in mapping:` before direct indexing.",
    "IndexError": "Validate sequence bounds (`0 <= idx < len(seq)`) before indexing.",
    "ValueError": "Validate and sanitize input domain/format before parsing or conversion.",
    "AttributeError": "Confirm the object is not `None` and implements the expected attribute via `hasattr()` or type narrowing.",
    "OSError": "Verify file/directory existence, permissions, and valid path encoding before I/O operations.",
    "RecursionError": "Ensure a reachable base case exists or rewrite the recursion iteratively with an explicit stack.",
}


@dataclass(frozen=True)
class ExecutionReport:
    ok: bool
    duration_ms: float
    peak_memory_kb: float
    input_types: dict[str, str]
    output_type: str
    raw_traceback: str
    error_type: str
    error_line: int | None
    error_source_line: str
    remediation: str


def inspect_value_type(value: Any) -> str:
    base = type(value).__name__
    return f"{base}(len={len(value)})" if isinstance(value, (list, tuple, set, dict)) else base


def profile_callable(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> ExecutionReport:
    in_types = {f"arg_{i}": inspect_value_type(v) for i, v in enumerate(args)}
    in_types.update({k: inspect_value_type(v) for k, v in kwargs.items()})
    tracemalloc.start()
    start_ns = time.perf_counter_ns()
    try:
        result = fn(*args, **kwargs)
        ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 4)
        _, peak = tracemalloc.get_traced_memory()
        return ExecutionReport(True, ms, round(peak / 1024.0, 3), in_types, inspect_value_type(result), "", "", None, "", "")
    except TRACKED_ERRORS as exc:
        ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 4)
        _, peak = tracemalloc.get_traced_memory()
        frames = traceback.extract_tb(exc.__traceback__)
        ln = frames[-1].lineno if frames else None
        src = linecache.getline(frames[-1].filename, ln).strip() if (frames and ln) else ""
        err_name = type(exc).__name__
        fix = REMEDIATION_GUIDE.get(err_name, "Inspect the traceback line and enforce input invariants.")
        return ExecutionReport(False, ms, round(peak / 1024.0, 3), in_types, "Exception", traceback.format_exc(), err_name, ln, src, fix)
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()


def inspect_python_file(file_path: Path) -> dict[str, Any]:
    raw = file_path.read_text(encoding="utf-8")
    try:
        compile(raw, str(file_path), "exec")
        return {"file": str(file_path), "syntax_ok": True, "raw_traceback": "", "remediation": ""}
    except SyntaxError as exc:
        return {
            "file": str(file_path),
            "syntax_ok": False,
            "error_type": "SyntaxError",
            "error_line": exc.lineno,
            "error_source_line": (exc.text or "").strip(),
            "raw_traceback": traceback.format_exc(),
            "remediation": REMEDIATION_GUIDE["SyntaxError"],
        }
