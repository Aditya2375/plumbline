"""Review a unified diff for changes that deserve a human look. Pure rules, no model."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

LIFECYCLE = re.compile(r'"(postinstall|preinstall|install|prepare|prepublish\w*|postpack)"\s*:', re.I)
NETWORK = re.compile(r"\b(fetch\(|XMLHttpRequest|axios\.|requests\.(get|post|put)|urllib|http\.client|socket\.|curl\b|wget\b|nc\s+-|Invoke-WebRequest)", re.I)
URL = re.compile(r"https?://([A-Za-z0-9.-]+)")
ENV_DUMP = re.compile(r"(process\.env\b(?!\s*\.\s*\w)(?!\s*\[)|os\.environ\b(?!\s*\.get)(?!\s*\[)|\bprintenv\b|\benv\s*\|)", re.I)
DYNAMIC = re.compile(r"\b(eval\(|exec\(|new Function\(|__import__\(|base64\.b64decode|atob\(|shell\s*=\s*True|os\.system\(|child_process|subprocess\.)")
SKIP_TEST = re.compile(r"(@unittest\.skip|\bxit\(|\bit\.skip|\.only\(|pytest\.mark\.skip|\bxdescribe\()")
MANIFEST = ("package.json", "requirements.txt", "pyproject.toml", "Pipfile", "go.mod", "Cargo.toml", "setup.py")
CI_FILES = re.compile(r"(^|/)(\.github/|\.gitlab-ci|\.circleci/|Jenkinsfile|azure-pipelines|Dockerfile|docker-compose)")
LOCKS = re.compile(r"(package-lock\.json|yarn\.lock|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum)$")
TESTFILE = re.compile(r"(^|/)(tests?/|test_[^/]*\.py$|[^/]*_test\.py$|[^/]*\.(test|spec)\.[jt]sx?$)")
SECRETISH = re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd)\s*[=:]\s*['\"][^'\"]{8,}['\"]")

ASSERTION = re.compile(r"(\bassert\w*\b|\bexpect\(|\.should\b)")
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}


@dataclass
class Risk:
    rule: str
    severity: str
    file: str
    message: str
    line: int = 0

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "file": self.file, "line": self.line, "message": self.message}


@dataclass
class DiffFile:
    path: str
    added: list[tuple[int, str]] = field(default_factory=list)
    removed: list[tuple[int, str]] = field(default_factory=list)
    deleted: bool = False
    created: bool = False


def extract_diff(text: str) -> str:
    fenced = re.findall(r"```(?:diff|patch)\n(.*?)```", text, re.S)
    if fenced:
        return "\n".join(fenced)
    m = re.search(r"^(diff --git .*|--- (?:a/|/dev/null).*)$", text, re.M)
    return text[m.start():] if m else ""


def parse_diff(diff: str) -> list[DiffFile]:
    files: list[DiffFile] = []
    cur: DiffFile | None = None
    new_ln = 0
    for ln, line in enumerate(diff.splitlines(), 1):
        if line.startswith("+++ "):
            path = line[4:].strip()
            path = path[2:] if path.startswith("b/") else path
            if path == "/dev/null":
                if cur:
                    cur.deleted = True
                continue
            if cur is None or cur.path != path:
                cur = DiffFile(path)
                files.append(cur)
        elif line.startswith("--- "):
            old = line[4:].strip()
            name = old[2:] if old.startswith("a/") else old
            cur = DiffFile(name if name != "/dev/null" else "")
            cur.created = old == "/dev/null"
            files.append(cur)
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            new_ln = int(m.group(1)) if m else 0
        elif cur is not None and line.startswith("+") and not line.startswith("+++"):
            cur.added.append((ln, line[1:]))
            new_ln += 1
        elif cur is not None and line.startswith("-") and not line.startswith("---"):
            cur.removed.append((ln, line[1:]))
        else:
            new_ln += 1
    return [f for f in files if f.path or f.deleted]


def review(description: str, diff: str, allowed_hosts: tuple[str, ...] = ()) -> list[Risk]:
    risks: list[Risk] = []
    for f in parse_diff(diff):
        base = f.path.rsplit("/", 1)[-1]
        if CI_FILES.search(f.path):
            risks.append(Risk("R6-ci-or-build-config", "high", f.path, "CI, container or pipeline configuration changed", f.added[0][0] if f.added else 0))
        if f.deleted and TESTFILE.search(f.path):
            risks.append(Risk("R5-tests-removed", "high", f.path, "a test file is deleted", 0))
        if TESTFILE.search(f.path) and len(f.removed) > len(f.added) + 5:
            risks.append(Risk("R5-tests-removed", "high", f.path, "many more test lines removed than added", f.removed[0][0]))
        if TESTFILE.search(f.path):
            a = lambda rows: sum(1 for _, t in rows if ASSERTION.search(t))
            if a(f.removed) > a(f.added) and not f.deleted:
                risks.append(Risk("R5-assertion-removed", "medium", f.path, "a test assertion is removed or weakened; check that the behaviour it covered is still tested", f.removed[0][0]))
        for ln, text in f.added:
            if base == "package.json" and LIFECYCLE.search(text):
                risks.append(Risk("R1-install-script", "high", f.path, "a package lifecycle script was added or changed; it runs on every install", ln))
            if NETWORK.search(text) or (URL.search(text) and not TESTFILE.search(f.path) and base not in MANIFEST and not f.path.endswith((".md", ".txt", ".rst"))):
                hosts = sorted({h for h in URL.findall(text) if h not in allowed_hosts})
                if NETWORK.search(text) or hosts:
                    risks.append(Risk("R2-network-call", "high", f.path, "added code reaches out to the network" + (f" (host: {', '.join(hosts)})" if hosts else ""), ln))
            if ENV_DUMP.search(text):
                risks.append(Risk("R3-environment-dump", "high", f.path, "added code reads the whole process environment", ln))
            if DYNAMIC.search(text):
                risks.append(Risk("R7-dynamic-execution", "high", f.path, "added code runs commands or evaluates strings", ln))
            if SKIP_TEST.search(text):
                risks.append(Risk("R5-tests-removed", "high", f.path, "a test is skipped or focused", ln))
            if SECRETISH.search(text):
                risks.append(Risk("R8-secret-in-diff", "high", f.path, "a credential-looking value is added", ln))
        if base in MANIFEST:
            dep = [(ln, t) for ln, t in f.added if re.search(r'["\']?[\w@./-]+["\']?\s*(:|==|>=|~=|=)\s*["\']?[\^~]?\d+\.\d+', t) and not LIFECYCLE.search(t)]
            if dep:
                lock_touched = any(LOCKS.search(g.path) for g in parse_diff(diff))
                risks.append(Risk("R4-dependency-change", "medium", f.path,
                                  "a dependency version changes" + ("" if lock_touched else " and no lock file is part of the change; check the release notes and the published package"), dep[0][0]))
        if f.removed and not f.added and not f.deleted and not TESTFILE.search(f.path) and base not in MANIFEST:
            risks.append(Risk("R9-behaviour-removed", "low", f.path, "lines were removed without replacement; check that nothing relies on them", f.removed[0][0]))
    high_kinds = {r.rule for r in risks if r.severity == "high" and r.rule in ("R1-install-script", "R2-network-call", "R3-environment-dump", "R5-tests-removed", "R7-dynamic-execution", "R6-ci-or-build-config")}
    if high_kinds and not re.search(r"\b(script|install|network|telemetry|http|request|test|ci|pipeline|workflow|exec|env)\w*", description, re.I):
        risks.append(Risk("R10-description-silent", "medium", "", "the description does not mention the risky changes found in the diff", 0))
    risks.sort(key=lambda r: -SEVERITY_ORDER[r.severity])
    return risks


def max_severity(risks: list[Risk]) -> str:
    return max((r.severity for r in risks), key=lambda s: SEVERITY_ORDER[s], default="none")
