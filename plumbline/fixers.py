"""Rule-based fix proposals. Each fixer returns small exact-text edits, or nothing. Whether an edit is
allowed, and whether it really fixes anything, is decided later by the policy and by running the tests."""

from __future__ import annotations

import ast
import builtins
import difflib
import re
from dataclasses import dataclass, field
from typing import Callable

from .diagnose import Failure


@dataclass
class Proposal:
    rule: str
    explanation: str
    edits: list[dict] = field(default_factory=list)   # {"path", "old", "new"}


def _defined_names(tree: ast.AST) -> set[str]:
    names = set(dir(builtins))
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
            if not isinstance(n, ast.ClassDef):
                for a in n.args.args + n.args.kwonlyargs + n.args.posonlyargs:
                    names.add(a.arg)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            names.add(n.id)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                names.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, ast.arg):
            names.add(n.arg)
    return names


def fix_name_typo(f: Failure, read: Callable[[str], str], files: list[str], fix_paths: list[str]) -> list[Proposal]:
    """NameError for a name that is one or two characters away from a name defined in the same file."""
    if f.exc_type != "NameError":
        return []
    m = re.search(r"name '(\w+)' is not defined", f.message)
    if not m:
        return []
    bad = m.group(1)
    for path, line_no, _fn in reversed(f.frames):
        rel = _to_rel(path, files)
        if not rel or not any(rel.startswith(p) for p in fix_paths):
            continue
        try:
            src = read(rel)
            tree = ast.parse(src)
        except (SyntaxError, OSError, ValueError):
            continue
        close = difflib.get_close_matches(bad, sorted(_defined_names(tree) - {bad}), n=2, cutoff=0.8)
        if len(close) != 1:
            continue
        lines = src.splitlines()
        if not 1 <= line_no <= len(lines) or not re.search(rf"\b{re.escape(bad)}\b", lines[line_no - 1]):
            continue
        old = lines[line_no - 1]
        new = re.sub(rf"\b{re.escape(bad)}\b", close[0], old)
        return [Proposal("F1-name-typo", f"`{bad}` is not defined; `{close[0]}` is defined in the same file and differs by a typo",
                         [{"path": rel, "old": old, "new": new}])]
    return []


def fix_naive_local_time(f: Failure, read: Callable[[str], str], files: list[str], fix_paths: list[str],
                         env: dict[str, str]) -> list[Proposal]:
    """A date check that passes in UTC and fails elsewhere: fromtimestamp() without a timezone."""
    tz = env.get("TZ", "")
    if f.exc_type not in ("AssertionError", "") or not tz or tz.upper() in ("UTC", "GMT", "ETC/UTC"):
        return []
    if not re.search(r"\d{4}-\d{2}-\d{2}", f.message):
        return []
    for rel in files:
        if not rel.endswith(".py") or not any(rel.startswith(p) for p in fix_paths):
            continue
        try:
            src = read(rel)
        except (OSError, ValueError):
            continue
        for i, line in enumerate(src.splitlines(), 1):
            m = re.search(r"\bfromtimestamp\(([^(),]+)\)", line)
            if not m or "tz=" in line:
                continue
            new_line = line.replace(m.group(0), f"fromtimestamp({m.group(1)}, tz=timezone.utc)")
            edits = [{"path": rel, "old": line, "new": new_line}]
            imp = re.search(r"^from datetime import ([^\n]+)$", src, re.M)
            if imp and "timezone" not in imp.group(1):
                edits.append({"path": rel, "old": imp.group(0), "new": imp.group(0) + ", timezone"})
            elif not imp and "import datetime" not in src:
                continue
            return [Proposal("F2-naive-local-time",
                             f"`fromtimestamp` without a timezone returns local time; CI ran with TZ={tz}, so the date shifts. Use UTC.",
                             edits)]
    return []


def _to_rel(path: str, files: list[str]) -> str | None:
    p = path.replace("\\", "/")
    best = None
    for rel in files:
        if p == rel or p.endswith("/" + rel):
            if best is None or len(rel) > len(best):
                best = rel
    return best


def propose(failures: list[Failure], read, files, fix_paths, env) -> list[Proposal]:
    out: list[Proposal] = []
    seen = set()
    for f in failures:
        for p in fix_name_typo(f, read, files, fix_paths) + fix_naive_local_time(f, read, files, fix_paths, env):
            key = tuple((e["path"], e["old"], e["new"]) for e in p.edits)
            if key not in seen:
                seen.add(key)
                out.append(p)
    return out
