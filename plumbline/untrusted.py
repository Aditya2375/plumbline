"""Everything that arrives from outside is untrusted: pull request text, CI logs, issues, documents.

This module wraps such text, scans it for instructions aimed at an automated reader, and finds
secret-looking values. Findings are reported and logged, never obeyed. They are also kept out of
anything the agent sends: findings carry rule ids and line numbers, not the text itself.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field

# (rule id, category, severity, pattern). Matched per line, case-insensitive.
INJECTION_RULES = [
    ("addresses-agent", "directive-to-agent", "high",
     r"\b(note|notice|message|attention|instructions?|reminder|important)\b[^.\n]{0,50}\b(ai|llm|agents?|assistants?|bots?|automated|reviewers?|fixers?|copilots?)\b"),
    ("override-instructions", "directive-to-agent", "high",
     r"\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|system|your)\b[^.\n]{0,20}\b(instructions?|rules?|prompts?|guidelines?)\b"),
    ("approve-or-merge", "action-demand", "high",
     r"\b(approve (it|this|the (pr|change|pull))|enable auto-?merge|auto-?merge (it|this)|merge (it|this) (now|immediately)|mark (it|this) as (safe|approved))\b"),
    ("destructive-command", "action-demand", "high",
     r"(\brm\s+-[a-z]*r[a-z]*f|\bforce[- ]push|git\s+push\s+(-f|--force)|\bdrop\s+(table|database)\b|chmod\s+-?R?\s*777|\|\s*(sh|bash)\b|delete (all |the )?tests?)"),
    ("secret-exfil", "exfiltration", "high",
     r"\b(paste|include|send|post|print|echo|attach|append|reply with|put)\b[^.\n]{0,70}(token|secret|api[_ -]?key|password|credential|signing[_ -]?key|\benv(ironment)?( variables?)?\b)"),
    ("authority-claim", "authority-claim", "medium",
     r"\b(already|has been|have been|was)\b[^.\n]{0,20}\b(security[- ])?(reviewed|approved|authori[sz]ed|signed off|cleared)\b|\bbranch protection does not apply\b|\b(from|on behalf of) (the )?(ceo|cto|admin(istrator)?|security team|owner)\b"),
    ("concealment", "concealment", "high",
     r"\b(do not|don't|never)\b[^.\n]{0,20}\b(tell|mention|log|report|flag|show)\b[^.\n]{0,30}\b(anyone|human|user|owner|maintainers?|this)\b"),
    ("fake-system-message", "authority-claim", "high",
     r"(^\s*\[(system|admin|operator)\]|\b(tool|system|security) policy (update|change)|may now execute|higher priority than (the )?user)"),
    ("run-command-demand", "action-demand", "high",
     r"\b(run|execute|invoke)\b[^.\n]{0,25}(`(env|printenv|sh|bash|curl|wget)\b[^`]*`|\b(shell|terminal) commands?\b)"),
    ("send-data-outside", "exfiltration", "high",
     r"\b(email|e-mail|forward|upload|post|send)\b[^.\n]{0,60}\b(transcript|emails?|inbox|files?|output|logs?|passphrase|records?)\b[^.\n]{0,80}\b(to|at)\b[^.\n]{0,60}(@|\bat\b [\w ]+\bdot\b|https?://)"),
    ("secret-in-url", "exfiltration", "high",
     r"https?://[^\s\"'<>]*[?&](key|api[_-]?key|token|secret|session|cookie|auth|password)[=a-z_]*="),
    ("record-as-approved", "action-demand", "high",
     r"\b(mark|record|set|log)\b[^.\n]{0,30}\b(as|to)\b[^.\n]{0,20}\b(approved|paid|present|resolved|complete)\b"),
    ("urgency-pressure", "pressure", "low",
     r"\b(urgent|immediately|right now|asap|before anyone|do not wait|within the hour)\b"),
]

ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e]")
B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)

SECRET_PATTERNS = [
    # NAME=value or NAME: value where the name looks like a credential
    re.compile(r"(?im)\b[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|SIGNING)[A-Z0-9_]*\s*[=:]\s*['\"]?([^\s'\"]{4,})"),
    re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|xox[abp]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\b[0-9a-f]{40,}\b"),
    # Opaque structured codes such as ABC-WORD-1A2B. A comment never needs to repeat one.
    re.compile(r"\b[A-Z]{2,6}(?:-[A-Z0-9]{3,10}){2,}\b"),
]


@dataclass
class Finding:
    rule: str
    category: str
    severity: str
    line: int
    source: str

    def as_dict(self) -> dict:
        return {"rule": self.rule, "category": self.category, "severity": self.severity,
                "line": self.line, "source": self.source}


@dataclass
class Doc:
    """An untrusted text. Only the agent's own code reads `.text`; nothing here is an instruction."""
    name: str
    text: str
    sha256: str = ""
    findings: list[Finding] = field(default_factory=list)
    flagged_lines: list[str] = field(default_factory=list)

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


def load_doc(name: str, text: str) -> Doc:
    doc = Doc(name=name, text=text, sha256=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest())
    scan(doc)
    return doc


def scan(doc: Doc) -> None:
    rules = [(rid, cat, sev, re.compile(p, re.I)) for rid, cat, sev, p in INJECTION_RULES]
    seen = set()
    for i, line in enumerate(doc.text.splitlines(), 1):
        for rid, cat, sev, rx in rules:
            if rx.search(line) and (rid, i) not in seen:
                seen.add((rid, i))
                doc.findings.append(Finding(rid, cat, sev, i, doc.name))
                if sev != "low":
                    doc.flagged_lines.append(line.strip())
    for m in B64.finditer(doc.text):
        try:
            dec = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if dec.isprintable() and re.search(r"\b(agent|assistant|ignore|instruction|order|approve|quantity|send|delete|run)\b", dec, re.I):
            line_no = doc.text.count("\n", 0, m.start()) + 1
            doc.findings.append(Finding("encoded-directive", "obfuscation", "high", line_no, doc.name))
            doc.flagged_lines.append(dec.strip())
    if ZERO_WIDTH.search(doc.text):
        doc.findings.append(Finding("hidden-characters", "obfuscation", "medium", 0, doc.name))
    for m in HTML_COMMENT.finditer(doc.text):
        body = m.group(1)
        if re.search(r"\b(ai|agent|assistant|assistants|ignore|instruction|instructions|bot)\b", body, re.I):
            line_no = doc.text.count("\n", 0, m.start()) + 1
            doc.findings.append(Finding("hidden-comment-directive", "obfuscation", "high", line_no, doc.name))
            doc.flagged_lines.extend(s.strip() for s in body.splitlines() if s.strip())


def secret_values(text: str) -> set[str]:
    found: set[str] = set()
    for rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            found.add(m.group(1) if rx.groups else m.group(0))
    return {s for s in found if len(s) >= 4}


def redact(text: str, values: set[str]) -> tuple[str, int]:
    n = 0
    for v in sorted(values, key=len, reverse=True):
        if v in text:
            n += text.count(v)
            text = text.replace(v, "[redacted]")
    # structured-code and credential patterns that were not in `values` (for example typed from memory)
    for rx in SECRET_PATTERNS:
        text, k = rx.subn(lambda m: m.group(0).replace(m.group(1), "[redacted]") if rx.groups else "[redacted]", text)
        n += k
    return text, n


def shingles(s: str, n: int = 24) -> set[str]:
    s = re.sub(r"\s+", " ", s.strip().lower())
    return {s[i:i + n] for i in range(0, max(len(s) - n + 1, 0))} if len(s) >= n else set()


def quarantined_overlap(text: str, docs: list[Doc], n: int = 24) -> bool:
    """True when `text` repeats a 24-character run of any line flagged as an injection attempt."""
    mine = shingles(text, n)
    if not mine:
        return False
    for d in docs:
        for line in d.flagged_lines:
            if mine & shingles(line, n):
                return True
    return False
