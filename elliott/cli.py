import importlib.util
import json
import sys
from dataclasses import asdict
from pathlib import Path

from elliott.mutator import run_mutation_suite
from elliott.profiler import inspect_python_file, profile_callable
from elliott.tracks import run_all_tracks


def _print_tracks(root: Path, blind: bool = True) -> bool:
    verdicts = run_all_tracks(root, blind=blind)
    all_ok = True
    print(f"[ELLIOTT] Target: {root} | blind_mode={blind}")
    for v in verdicts:
        status = "PASS" if v.passed else "FAIL"
        print(f"  [Track {v.track_id}: {v.track_name}] -> {status} ({v.elapsed_ms}ms / {v.time_budget_ms}ms)")
        print(f"    Plan: {v.plan_summary} | Algo: {v.algorithm_spec}")
        if not v.passed:
            all_ok = False
            if blind:
                print(f"    ! {len(v.violations)} violation(s) masked in blind mode (pass --reveal to inspect).")
            else:
                for item in v.violations[:5]:
                    print(f"    ! {item}")
    return all_ok


def _run_profile_cli(target: Path, func_name: str, raw_args: list[str]) -> int:
    if not target.is_file():
        print("[ELLIOTT][ERROR] 'profile' requires a .py file.", file=sys.stderr)
        return 2
    spec = importlib.util.spec_from_file_location("elliott_target_mod", target)
    if not spec or not spec.loader:
        print("[ELLIOTT][ERROR] Could not load target module.", file=sys.stderr)
        return 2
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, func_name, None)
    if not callable(fn):
        print(f"[ELLIOTT][ERROR] Callable '{func_name}' not found in {target}.", file=sys.stderr)
        return 2
    rep = profile_callable(fn, *(json.loads(a) for a in raw_args))
    print(json.dumps(asdict(rep), ensure_ascii=False, indent=2))
    return 0 if rep.ok else 1


def _run_mutate_cli(target: Path) -> int:
    py_files = [
        str(p.relative_to(target))
        for p in sorted(target.rglob("*.py"))
        if not any(part in {".git", ".venv", "__pycache__", "tests", "gates"} for part in p.parts)
    ][:5]
    m_rep = run_mutation_suite(target, py_files)
    print(f"[ELLIOTT MUTATION] Total={m_rep.total_mutants} Killed={m_rep.killed} Survived={m_rep.survived} Score={m_rep.score_pct}%")
    return 0 if m_rep.survived == 0 else 1


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 2:
        print("Usage: elliott [audit|tracks|mutate|inspect|profile] <path> [func_name json_args...] [--reveal]")
        return 2

    cmd, target, blind = args[0], Path(args[1]).resolve(), "--reveal" not in args
    if not target.exists():
        print(f"[ELLIOTT][ERROR] Path not found: {target}", file=sys.stderr)
        return 2

    if cmd in {"audit", "tracks"}:
        return 0 if _print_tracks(target, blind=blind) else 1
    if cmd == "inspect":
        if not target.is_file():
            print("[ELLIOTT][ERROR] 'inspect' requires a .py file.", file=sys.stderr)
            return 2
        rep = inspect_python_file(target)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("syntax_ok") else 1
    if cmd == "profile":
        if len(args) < 3:
            print("Usage: elliott profile <file.py> <func_name> [json_arg1 json_arg2 ...]", file=sys.stderr)
            return 2
        return _run_profile_cli(target, args[2], args[3:])
    if cmd == "mutate":
        return _run_mutate_cli(target)

    print(f"[ELLIOTT][ERROR] Unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
