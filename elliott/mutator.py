import ast
import importlib.util
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class MutantResult:
    file: str
    line: int
    mutation_desc: str
    killed: bool


@dataclass(frozen=True)
class MutationReport:
    total_mutants: int
    killed: int
    survived: int
    score_pct: float
    passed: bool
    survived_details: list[MutantResult]


class _SingleSiteMutator(ast.NodeTransformer):
    def __init__(self, target_index: int) -> None:
        self.target_index = target_index
        self.current_index = 0
        self.applied_desc = ""
        self.applied_line = 0

    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        self.generic_visit(node)
        swap_map: dict[type[ast.cmpop], tuple[ast.cmpop, str]] = {
            ast.Eq: (ast.NotEq(), "== -> !="),
            ast.NotEq: (ast.Eq(), "!= -> =="),
            ast.Gt: (ast.LtE(), "> -> <="),
            ast.Lt: (ast.GtE(), "< -> >="),
            ast.GtE: (ast.Lt(), ">= -> <"),
            ast.LtE: (ast.Gt(), "<= -> >"),
        }
        new_ops: list[ast.cmpop] = []
        for op in node.ops:
            op_type = type(op)
            if op_type in swap_map:
                if self.current_index == self.target_index:
                    rep, desc = swap_map[op_type]
                    new_ops.append(rep)
                    self.applied_desc = desc
                    self.applied_line = getattr(node, "lineno", 0)
                else:
                    new_ops.append(op)
                self.current_index += 1
            else:
                new_ops.append(op)
        node.ops = new_ops
        return node

    def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
        self.generic_visit(node)
        op_map: dict[type[ast.operator], tuple[ast.operator, str]] = {
            ast.Add: (ast.Sub(), "+ -> -"),
            ast.Sub: (ast.Add(), "- -> +"),
            ast.Mult: (ast.Div(), "* -> /"),
        }
        op_type = type(node.op)
        if op_type in op_map:
            if self.current_index == self.target_index:
                rep, desc = op_map[op_type]
                node.op = rep
                self.applied_desc = desc
                self.applied_line = getattr(node, "lineno", 0)
            self.current_index += 1
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, bool):
            if self.current_index == self.target_index:
                self.applied_desc = f"{node.value} -> {not node.value}"
                self.applied_line = getattr(node, "lineno", 0)
                self.current_index += 1
                return ast.copy_location(ast.Constant(value=not node.value), node)
            self.current_index += 1
        return node


def generate_mutated_variants(source_code: str, max_variants: int = 8) -> list[tuple[int, str, str]]:
    tree = ast.parse(source_code)
    counter = _SingleSiteMutator(target_index=-1)
    counter.visit(tree)
    total_sites = min(counter.current_index, max_variants)

    variants: list[tuple[int, str, str]] = []
    for idx in range(total_sites):
        fresh_tree = ast.parse(source_code)
        transformer = _SingleSiteMutator(target_index=idx)
        mutated_tree = transformer.visit(fresh_tree)
        ast.fix_missing_locations(mutated_tree)
        if transformer.applied_desc:
            variants.append((transformer.applied_line, transformer.applied_desc, ast.unparse(mutated_tree)))
    return variants



def discover_test_command(sandbox: Path) -> list[str]:
    if importlib.util.find_spec("pytest") is not None:
        return [sys.executable, "-m", "pytest", "-q"]
    test_dirs = [d.name for d in sandbox.iterdir() if d.is_dir() and d.name.lower().startswith("test")]
    if test_dirs:
        return [sys.executable, "-m", "unittest", "discover", "-s", test_dirs[0]]
    return [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test*.py"]

def run_mutation_suite(
    project_root: Path,
    target_rel_files: list[str],
    test_cmd: list[str] | None = None,
    timeout_sec: float = 15.0,
) -> MutationReport:
    results: list[MutantResult] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        sandbox = Path(tmpdir) / "sandbox"
        shutil.copytree(
            project_root,
            sandbox,
            ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "data"),
        )
        cmd = test_cmd or discover_test_command(sandbox)
        for rel_path in target_rel_files:
            target_file = sandbox / rel_path
            if not target_file.exists():
                continue
            original_code = target_file.read_text(encoding="utf-8")
            variants = generate_mutated_variants(original_code, max_variants=6)
            for line_no, desc, mutated_code in variants:
                target_file.write_text(mutated_code, encoding="utf-8")
                try:
                    proc = subprocess.run(cmd, cwd=sandbox, capture_output=True, timeout=timeout_sec, check=False)
                    killed = proc.returncode != 0
                except subprocess.TimeoutExpired:
                    killed = True
                results.append(MutantResult(file=rel_path, line=line_no, mutation_desc=desc, killed=killed))
            target_file.write_text(original_code, encoding="utf-8")

    total = len(results)
    killed_count = sum(1 for r in results if r.killed)
    survived_list = [r for r in results if not r.killed]
    if total == 0:
        return MutationReport(0, 0, 0, 0.0, False, [])
    score = round((killed_count / total) * 100.0, 2)
    return MutationReport(total, killed_count, len(survived_list), score, len(survived_list) == 0, survived_list)
