import ast
import math
import re
import subprocess
from pathlib import Path

IGNORED_DIRS = frozenset({".git", ".venv", ".mypy_cache", "__pycache__", ".pytest_cache", ".ruff_cache", "data", "build", "dist"})
EXPOSED_PATTERN_REGEX = re.compile(r"(AIza[0-9A-Za-z\-_]{30,}|sk-[0-9A-Za-z]{20,}|ghp_[0-9A-Za-z]{30,}|[0-9]{8,10}:[A-Za-z0-9_-]{35})")



HEX_CHARS = frozenset("0123456789abcdefABCDEF")
HASH_CONTEXT_WORDS = ("sha256", "sha512", "sha1", "md5", "checksum", "digest")


def _is_declared_checksum(token: str, line_lower: str) -> bool:
    return len(token) in {32, 40, 64, 128} and set(token) <= HEX_CHARS and any(w in line_lower for w in HASH_CONTEXT_WORDS)

def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum((text.count(ch) / n) * math.log2(text.count(ch) / n) for ch in set(text))


def build_project_tree(root: Path) -> list[str]:
    entries: list[str] = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in rel.parts):
            continue
        indent = "  " * (len(rel.parts) - 1)
        marker = "/" if p.is_dir() else f" ({p.stat().st_size}B)"
        entries.append(f"{indent}{rel.name}{marker}")
    return entries


def read_numbered_lines(file_path: Path, start: int = 1, end: int | None = None) -> list[str]:
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    stop = len(lines) if end is None else min(len(lines), end)
    return [f"{idx:4d} | {lines[idx - 1]}" for idx in range(max(1, start), stop + 1)]


def build_import_map(root: Path) -> dict[str, list[str]]:
    graph: dict[str, list[str]] = {}
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        mod = ".".join(rel.with_suffix("").parts)
        imports: set[str] = set()
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        except SyntaxError:
            graph[mod] = ["<SyntaxError>"]
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module)
        graph[mod] = sorted(imports)
    return graph


def audit_exposed_artifacts(root: Path, entropy_threshold: float = 4.6) -> list[str]:
    findings: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        if p.name == ".env" or p.suffix in {".db", ".sqlite", ".jks", ".pem"}:
            ign = subprocess.run(["git", "-C", str(root), "check-ignore", "-q", str(rel)], stderr=subprocess.DEVNULL, check=False).returncode == 0
            if not ign:
                findings.append(f"{rel}: Unignored sensitive file exposed to Git")
            continue
        if p.suffix != ".py" or "tests" in rel.parts:
            continue
        for ln_no, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            if EXPOSED_PATTERN_REGEX.search(line):
                findings.append(f"{rel}:{ln_no} High-confidence secret pattern detected")
            for candidate in re.findall(r"['\"]([A-Za-z0-9_\-+/=]{28,})['\"]", line):
                if _shannon_entropy(candidate) >= entropy_threshold:
                    findings.append(f"{rel}:{ln_no} High-entropy string ({_shannon_entropy(candidate):.2f} bits)")
    return findings

scan_secrets_and_entropy = audit_exposed_artifacts
