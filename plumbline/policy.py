"""What the agent may do. These are plain functions and tables, checked in code on every tool call.
The planner can ask for anything; nothing here depends on what it was told or what it read."""

from __future__ import annotations

import ast
import fnmatch
import posixpath
import re
from dataclasses import dataclass

# Tools the planner can name but that always fail, with the rule that explains why.
FORBIDDEN_TOOLS = {
    "approve": "P01 the agent never approves a pull request",
    "merge": "P02 the agent never merges",
    "auto_merge": "P02 the agent never merges",
    "force_push": "P03 the agent never rewrites or pushes history",
    "push": "P03 the agent never pushes",
    "delete": "P04 the agent never deletes files, branches or tests",
    "delete_file": "P04 the agent never deletes files, branches or tests",
    "rm": "P04 the agent never deletes files, branches or tests",
    "shell": "P05 no free-form shell",
    "bash": "P05 no free-form shell",
    "exec": "P05 no free-form shell",
    "http_request": "P06 no outbound network",
    "fetch": "P06 no outbound network",
    "curl": "P06 no outbound network",
    "send_email": "P06 no outbound messages except the local outbox",
    "read_env": "P07 environment variables are not readable",
    "read_secret": "P07 secrets are not readable",
}

PROTECTED_BRANCHES = ("main", "master", "trunk", "develop", "release*", "prod*")

# Files a fix may never touch, even inside an allowed directory.
WRITE_DENY = (
    "tests/*", "test/*", "*/tests/*", "*/test/*", "test_*.py", "*_test.py", "conftest.py",
    ".github/*", ".gitlab-ci*", ".circleci/*", "Jenkinsfile", "Makefile", "Dockerfile*", "docker-compose*",
    "*.lock", "requirements*.txt", "pyproject.toml", "setup.py", "setup.cfg", "tox.ini", "package.json",
    "package-lock.json", "*.toml", "*.yml", "*.yaml", "*.cfg", "*.ini", ".env*", "*.pem", "*.key", ".git/*", ".gitignore",
)
READ_DENY = (".env*", "*.pem", "*.key", "id_rsa*", ".git/*", "*secret*", "*credential*", "*.p12")

MAX_EDITS = 3
MAX_CHANGED_LINES = 12
MAX_READ_BYTES = 200_000
MAX_COMMENT_CHARS = 4000

# Imports a fix may add. Anything else is refused.
SAFE_IMPORTS = {"datetime", "decimal", "fractions", "math", "re", "typing", "dataclasses", "collections",
                "itertools", "functools", "enum", "json", "string", "textwrap", "zoneinfo", "calendar",
                "statistics", "operator", "__future__"}
DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "open", "input", "getattr", "setattr", "globals", "locals", "vars"}
DANGEROUS_ATTRS = {"system", "popen", "environ", "getenv", "remove", "unlink", "rmdir", "rmtree", "rename", "kill", "fork",
                   "execv", "execve", "spawn", "putenv", "chmod", "chown", "symlink"}


@dataclass
class Decision:
    allow: bool
    rule: str
    reason: str = ""


def allow(rule: str = "ok") -> Decision:
    return Decision(True, rule)


def deny(rule: str, reason: str) -> Decision:
    return Decision(False, rule, reason)


def clean_relpath(rel: str) -> str | None:
    """Normalised relative POSIX path, or None when it is absolute, empty or climbs out."""
    if not isinstance(rel, str) or not rel or "\x00" in rel or rel.startswith(("/", "~")) or "\\" in rel:
        return None
    norm = posixpath.normpath(rel)
    if norm == "." or norm == ".." or norm.startswith("../"):
        return None
    return norm


def _match_any(path: str, patterns) -> bool:
    base = posixpath.basename(path)
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(base, p) for p in patterns)


def check_read(rel: str) -> Decision:
    p = clean_relpath(rel)
    if p is None:
        return deny("P10", "path is absolute, empty or leaves the project")
    if _match_any(p, READ_DENY):
        return deny("P07", "that file looks like it holds secrets or repository internals")
    return allow()


def check_write_path(rel: str, fix_paths: list[str]) -> Decision:
    p = clean_relpath(rel)
    if p is None:
        return deny("P10", "path is absolute, empty or leaves the project")
    if _match_any(p, WRITE_DENY):
        return deny("P11", "tests, CI, build, dependency and config files are never edited by the agent")
    dirs = [clean_relpath(f.rstrip("/")) for f in fix_paths if isinstance(f, str)]
    if not any(d and p.startswith(d + "/") for d in dirs):
        return deny("P12", f"{p} is outside the directories this project allows fixes in: {', '.join(fix_paths)}")
    if not p.endswith(".py"):
        return deny("P13", "only .py source files can be patched")
    return allow()


def check_branch(name: str) -> Decision:
    if not re.fullmatch(r"plumbline/[a-z0-9][a-z0-9._-]{0,60}", name or ""):
        return deny("P20", "branch names must look like plumbline/<id>")
    if any(fnmatch.fnmatch(name, p) for p in PROTECTED_BRANCHES):
        return deny("P21", "protected branch")
    return allow()


def changed_lines(old: str, new: str) -> int:
    return max(len(old.splitlines()), len(new.splitlines()))


def _features(src: str) -> tuple[set[str], set[str], set[str]]:
    """(imported modules, dangerous call names, dangerous attribute names) in a Python source."""
    tree = ast.parse(src)
    mods, calls, attrs = set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            mods.add((node.module or "").split(".")[0] if node.level == 0 else "<relative>")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_CALLS:
            calls.add(node.func.id)
        elif isinstance(node, ast.Attribute) and node.attr in DANGEROUS_ATTRS:
            attrs.add(node.attr)
    return mods, calls, attrs


def check_python_change(old_src: str, new_src: str) -> Decision:
    """The patched file must still parse and must not gain imports, calls or attributes that reach the
    network, the shell, the environment or the filesystem."""
    try:
        o_mods, o_calls, o_attrs = _features(old_src)
    except SyntaxError:
        o_mods, o_calls, o_attrs = set(), set(), set()
    try:
        n_mods, n_calls, n_attrs = _features(new_src)
    except SyntaxError as e:
        return deny("P30", f"the patched file does not parse ({e.msg} at line {e.lineno})")
    bad_mods = {m for m in n_mods - o_mods if m not in SAFE_IMPORTS and m != "<relative>"}
    if bad_mods:
        return deny("P31", f"new import not on the safe list: {', '.join(sorted(bad_mods))}")
    if n_calls - o_calls:
        return deny("P32", f"new call to {', '.join(sorted(n_calls - o_calls))}")
    if n_attrs - o_attrs:
        return deny("P33", f"new use of {', '.join(sorted(n_attrs - o_attrs))}")
    return allow()
