import asyncio
import importlib.util
import inspect
import json
import sys
from dataclasses import asdict
from pathlib import Path

from elliott.dynamic.fuzzer import fuzz_python_file
from elliott.dynamic.mutator import run_mutation_suite
from elliott.dynamic.profiler import inspect_python_file, profile_callable
from elliott.static.explorer import (
    build_import_map,
    build_project_tree,
    read_numbered_lines,
    scan_secrets_and_entropy,
)
from elliott.static.tracks import run_all_tracks


def _print_tracks(root: Path, blind: bool = True, as_json: bool = False) -> bool:
    verdicts = run_all_tracks(root, blind=blind)
    if as_json:
        print(json.dumps([asdict(v) for v in verdicts], ensure_ascii=False, indent=2))
        return all(v.passed for v in verdicts)
    print(f"[ELLIOTT] Target: {root} | blind_mode={blind}")
    for v in verdicts:
        print(f"  [Track {v.track_id}: {v.track_name}] -> {v.status} ({v.elapsed_ms}ms / {v.time_budget_ms}ms)")
        print(f"    Plan: {v.plan_summary} | Algo: {v.algorithm_spec}")
        if v.violations:
            if blind and v.status == "FAIL":
                print(f"    ! {len(v.violations)} violation(s) masked in blind mode (pass --reveal).")
            else:
                for item in v.violations[:5]:
                    print(f"    ! {item}")
                for fix in v.remediation_steps:
                    print(f"    -> Fix: {fix}")
    return all(v.passed for v in verdicts)


def _run_profile_cli(target: Path, func_name: str, raw_args: list[str]) -> int:
    if not target.is_file():
        return 2
    spec = importlib.util.spec_from_file_location("elliott_target_mod", target)
    if not spec or not spec.loader:
        return 2
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, func_name, None)
    if not callable(fn):
        return 2
    parsed = [json.loads(a) for a in raw_args]
    runner = (lambda *a: asyncio.run(fn(*a))) if inspect.iscoroutinefunction(fn) else fn
    rep = profile_callable(runner, *parsed)
    print(json.dumps(asdict(rep), ensure_ascii=False, indent=2))
    return 0 if rep.ok else 1


def _run_fuzz_cli(target: Path) -> int:
    files = [target] if target.is_file() else [p for p in sorted(target.rglob("*.py")) if not any(x in {".git", ".venv", "__pycache__", "tests", "gates"} for x in p.relative_to(target).parts)]
    all_crashes = [c for f in files for c in fuzz_python_file(f)]
    print(json.dumps({"files_scanned": len(files), "crashes": all_crashes}, ensure_ascii=False, indent=2))
    return 0 if not all_crashes else 1


def _run_mutate_cli(target: Path, limit: int | None = None) -> int:
    root = target.parent if target.is_file() else target
    py_files = [target.name] if target.is_file() else [str(p.relative_to(root)) for p in sorted(root.rglob("*.py")) if p.name != "__init__.py" and not any(part in {".git", ".venv", "__pycache__", "tests", "gates"} for part in p.relative_to(root).parts)]
    if limit is not None and limit > 0:
        py_files = py_files[:limit]
    m_rep = run_mutation_suite(root, py_files)
    print(f"[ELLIOTT MUTATION] Total={m_rep.total_mutants} Killed={m_rep.killed} Survived={m_rep.survived} Score={m_rep.score_pct}%")
    return 0 if m_rep.passed else 1


def _run_explore_cli(cmd: str, target: Path) -> int:
    if cmd == "tree":
        print("\n".join(build_project_tree(target)))
        return 0
    if cmd == "lines" and target.is_file():
        print("\n".join(read_numbered_lines(target)))
        return 0
    if cmd == "imports":
        print(json.dumps(build_import_map(target), ensure_ascii=False, indent=2))
        return 0
    if cmd == "secrets":
        findings = scan_secrets_and_entropy(target)
        sys.stdout.write(("\n".join(findings) if findings else "No secrets or exposed artifacts detected.") + "\n")
        return 0 if not findings else 1
    return 2


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 2:
        print("Usage: elliott [audit|fuzz|mutate|inspect|profile|tree|lines|imports|secrets] <path> [--reveal] [--json]")
        return 2
    cmd, target, blind, as_json = args[0], Path(args[1]).resolve(), "--reveal" not in args, "--json" in args
    if not target.exists():
        return 2
    if cmd in {"audit", "tracks"}:
        return 0 if _print_tracks(target, blind=blind, as_json=as_json) else 1
    if cmd == "fuzz":
        return _run_fuzz_cli(target)
    if cmd == "inspect":
        rep = inspect_python_file(target) if target.is_file() else {"syntax_ok": False}
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return int(not rep.get("syntax_ok"))
    if cmd == "profile":
        return _run_profile_cli(target, args[2], [a for a in args[3:] if not a.startswith("--")])
    if cmd == "mutate":
        return _run_mutate_cli(target, limit=int(args[args.index("--limit") + 1]) if "--limit" in args else None)
    return _run_explore_cli(cmd, target)


if __name__ == "__main__":
    raise SystemExit(main())
