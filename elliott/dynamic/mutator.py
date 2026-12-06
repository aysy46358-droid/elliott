import ast
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elliott.domain.models import MutantResult, MutationReport

CMP_SWAPS: dict[type[ast.cmpop], tuple[ast.cmpop, str]] = {
    ast.Eq: (ast.NotEq(), "== -> !="), ast.NotEq: (ast.Eq(), "!= -> =="),
    ast.Gt: (ast.LtE(), "> -> <="), ast.Lt: (ast.GtE(), "< -> >="),
    ast.GtE: (ast.Lt(), ">= -> <"), ast.LtE: (ast.Gt(), "<= -> >"),
    ast.Is: (ast.IsNot(), "is -> is not"), ast.IsNot: (ast.Is(), "is not -> is"),
    ast.In: (ast.NotIn(), "in -> not in"), ast.NotIn: (ast.In(), "not in -> in"),
}
BIN_SWAPS: dict[type[ast.operator], tuple[ast.operator, str]] = {
    ast.Add: (ast.Sub(), "+ -> -"), ast.Sub: (ast.Add(), "- -> +"),
    ast.Mult: (ast.Div(), "* -> /"), ast.FloorDiv: (ast.Mod(), "// -> %"),
    ast.Pow: (ast.Mult(), "** -> *"),
}


class _FullSpectrumMutator(ast.NodeTransformer):
    def __init__(self, target_index: int) -> None:
        self.target_index, self.current_index, self.applied_desc, self.applied_line = target_index, 0, "", 0

    def _hit(self, node: ast.AST, desc: str) -> bool:
        matched = self.current_index == self.target_index
        if matched:
            self.applied_desc, self.applied_line = desc, getattr(node, "lineno", 0)
        self.current_index += 1
        return matched

    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        self.generic_visit(node)
        node.ops = [CMP_SWAPS[type(op)][0] if type(op) in CMP_SWAPS and self._hit(node, CMP_SWAPS[type(op)][1]) else op for op in node.ops]
        return node

    def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
        self.generic_visit(node)
        if type(node.op) in BIN_SWAPS and self._hit(node, BIN_SWAPS[type(node.op)][1]):
            node.op = BIN_SWAPS[type(node.op)][0]
        return node

    def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
        self.generic_visit(node)
        if isinstance(node.op, ast.And) and self._hit(node, "and -> or"):
            node.op = ast.Or()
        elif isinstance(node.op, ast.Or) and self._hit(node, "or -> and"):
            node.op = ast.And()
        return node

    def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
        self.generic_visit(node)
        if isinstance(node.op, ast.Not) and self._hit(node, "not x -> x"):
            return node.operand
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, bool) and self._hit(node, f"{node.value} -> {not node.value}"):
            return ast.copy_location(ast.Constant(value=not node.value), node)
        if type(node.value) is int and self._hit(node, f"{node.value} -> {node.value + 1}"):
            return ast.copy_location(ast.Constant(value=node.value + 1), node)
        if isinstance(node.value, str) and node.value and self._hit(node, "str -> ''"):
            return ast.copy_location(ast.Constant(value=""), node)
        return node

    def visit_Return(self, node: ast.Return) -> ast.AST:
        if node.value is not None and not (isinstance(node.value, ast.Constant) and node.value.value is None) and self._hit(node, "return expr -> return None"):
            return ast.copy_location(ast.Return(value=ast.Constant(value=None)), node)
        return self.generic_visit(node)

    def visit_Raise(self, node: ast.Raise) -> ast.AST:
        if self._hit(node, "raise -> pass"):
            return ast.copy_location(ast.Pass(), node)
        return node

    def visit_Assign(self, node: ast.Assign) -> ast.AST:
        if self._hit(node, "stmt deletion (assign -> pass)"):
            return ast.copy_location(ast.Pass(), node)
        return self.generic_visit(node)


def generate_mutated_variants(source_code: str, max_variants: int = 12) -> list[tuple[int, str, str]]:
    counter = _FullSpectrumMutator(target_index=-1)
    counter.visit(ast.parse(source_code))
    variants: list[tuple[int, str, str]] = []
    for idx in range(min(counter.current_index, max_variants)):
        t = _FullSpectrumMutator(target_index=idx)
        m_tree = t.visit(ast.parse(source_code))
        ast.fix_missing_locations(m_tree)
        if t.applied_desc:
            variants.append((t.applied_line, t.applied_desc, ast.unparse(m_tree)))
    return variants


def discover_test_command(sandbox: Path) -> list[str]:
    if importlib.util.find_spec("pytest") is not None:
        return [sys.executable, "-m", "pytest", "--rootdir=.", "--import-mode=importlib", "-q"]
    test_dirs = [d.name for d in sandbox.iterdir() if d.is_dir() and "test" in d.name.lower()]
    if test_dirs:
        return [sys.executable, "-m", "unittest", "discover", "-s", test_dirs[0]]
    return [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test*.py"]


def run_mutation_suite(project_root: Path, target_rel_files: list[str], test_cmd: list[str] | None = None, timeout_sec: float = 15.0) -> MutationReport:
    results: list[MutantResult] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        sandbox = Path(tmpdir) / "sandbox"
        shutil.copytree(project_root, sandbox, ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "data"))
        cmd = test_cmd or discover_test_command(sandbox)
        env = {**os.environ, "PYTHONPATH": str(sandbox)}
        try:
            if subprocess.run(cmd, cwd=sandbox, env=env, capture_output=True, timeout=timeout_sec, check=False).returncode != 0:
                return MutationReport(0, 0, 0, 0.0, False, [])
        except subprocess.TimeoutExpired:
            return MutationReport(0, 0, 0, 0.0, False, [])
        for rel_path in target_rel_files:
            target_file = sandbox / rel_path
            if not target_file.exists():
                continue
            orig = target_file.read_text(encoding="utf-8")
            for ln, desc, mutated in generate_mutated_variants(orig, max_variants=10):
                target_file.write_text(mutated, encoding="utf-8")
                try:
                    killed = subprocess.run(cmd, cwd=sandbox, env=env, capture_output=True, timeout=timeout_sec, check=False).returncode != 0
                except subprocess.TimeoutExpired:
                    killed = True
                results.append(MutantResult(rel_path, ln, desc, killed))
            target_file.write_text(orig, encoding="utf-8")
    total, killed_cnt = len(results), sum(1 for r in results if r.killed)
    survived_list = [r for r in results if not r.killed]
    return MutationReport(total, killed_cnt, len(survived_list), round((killed_cnt / total) * 100.0, 2) if total else 0.0, total > 0 and not survived_list, survived_list)
