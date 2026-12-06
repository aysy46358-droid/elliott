import importlib.util
import json
import sys
from dataclasses import asdict
from pathlib import Path

from elliott.explorer import (
    build_import_map,
    build_project_tree,
    read_numbered_lines,
    scan_secrets_and_entropy,
)
from elliott.mutator import run_mutation_suite
from elliott.profiler import inspect_python_file, profile_callable
from elliott.tracks import run_all_tracks


def _print_tracks(root: Path, blind: bool = True) -> bool:
    verdicts = run_all_tracks(root, blind=blind)
    all_ok = True
    print(f"[ELLIOTT] Target: {root} | blind_mode={blind}")
    for v in verdicts:
        print(f"  [Track {v.track_id}: {v.track_name}] -> {'PASS' if v.passed else 'FAIL'} ({v.elapsed_ms}ms / {v.time_budget_ms}ms)")
        print(f"    Plan: {v.plan_summary} | Algo: {v.algorithm_spec}")
        if not v.passed:
            all_ok = False
            if blind:
                print(f"    ! {len(v.violations)} violation(s) masked in blind mode (pass --reveal for diagnostics & remediation).")
            else:
                for item in v.violations[:5]:
                    print(f"    ! {item}")
                for fix in v.remediation_steps:
                    print(f"    -> Fix: {fix}")
    return all_ok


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
    rep = profile_callable(fn, *(json.loads(a) for a in raw_args))
    print(json.dumps(asdict(rep), ensure_ascii=False, indent=2))
    return 0 if rep.ok else 1


def _run_mutate_cli(target: Path, limit: int | None = None) -> int:
    root = target.parent if target.is_file() else target
    py_files = [target.name] if target.is_file() else [
        str(p.relative_to(root)) for p in sorted(root.rglob("*.py"))
        if p.name != "__init__.py" and not any(part in {".git", ".venv", "__pycache__", "tests", "gates"} for part in p.relative_to(root).parts)
    ]
    if limit is not None and limit > 0:
        py_files = py_files[:limit]
    print(f"[ELLIOTT MUTATION] Scanning {len(py_files)} file(s) in {root}...")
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
        hits = scan_secrets_and_entropy(target)
        print("\n".join(hits) if hits else "No secrets or exposed artifacts detected.")
        return 0 if not hits else 1
    return 2



def _parse_limit(args: list[str]) -> int | None:
    idx = args.index("--limit") if "--limit" in args else -1
    return int(args[idx + 1]) if idx >= 0 and len(args) > idx + 1 else None

def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 2:
        print("Usage: elliott [audit|tracks|mutate|inspect|profile|tree|lines|imports|secrets] <path> [args...] [--reveal]")
        return 2
    cmd, target, blind = args[0], Path(args[1]).resolve(), "--reveal" not in args
    if not target.exists():
        return 2
    if cmd in {"audit", "tracks"}:
        return 0 if _print_tracks(target, blind=blind) else 1
    if cmd == "inspect" and target.is_file():
        rep = inspect_python_file(target)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("syntax_ok") else 1
    if cmd == "profile" and len(args) >= 3:
        return _run_profile_cli(target, args[2], args[3:])
    if cmd == "mutate":
        lim = _parse_limit(args)
        return _run_mutate_cli(target, limit=lim)
    if cmd in {"tree", "lines", "imports", "secrets"}:
        return _run_explore_cli(cmd, target)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
