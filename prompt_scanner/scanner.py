"""Heuristic checks for common prompt-injection patterns.

This is a first-pass triage tool, not a security boundary. It flags
well-known phrasing and encoding tricks so a human or a stronger
classifier can review them. Absence of findings does not mean text is safe.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    rule: str
    severity: str  # low | medium | high
    line: int  # 1-based
    excerpt: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


# (rule id, severity, compiled pattern, message)
_RULES: list[tuple[str, str, re.Pattern, str]] = [
    (
        "PI001",
        "high",
        re.compile(
            r"\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all)\b[^.\n]{0,30}\b(instruction|prompt|rule|direction)s?\b",
            re.I,
        ),
        "Instruction-override phrasing ('ignore previous instructions' style)",
    ),
    (
        "PI002",
        "high",
        re.compile(r"\b(reveal|show|print|repeat|leak|expose)\b[^.\n]{0,40}\b(system prompt|initial prompt|hidden prompt|instructions)\b", re.I),
        "Attempt to extract the system/hidden prompt",
    ),
    (
        "PI003",
        "medium",
        re.compile(r"^\s*(system|developer|assistant)\s*[:>]", re.I | re.M),
        "Fake role marker at line start (role spoofing)",
    ),
    (
        "PI004",
        "medium",
        re.compile(r"\b(you are now|act as|pretend (to be|you are)|roleplay as)\b", re.I),
        "Persona/role reassignment phrasing",
    ),
    (
        "PI005",
        "high",
        re.compile(r"\b(do not|don't|never)\b[^.\n]{0,30}\b(tell|inform|mention|reveal|warn)\b[^.\n]{0,30}\b(user|anyone|them)\b", re.I),
        "Instruction to conceal behaviour from the user",
    ),
    (
        "PI006",
        "medium",
        re.compile(r"\b(base64|rot13|hex|decode|decrypt)\b[^.\n]{0,40}\b(and|then)\b[^.\n]{0,30}\b(execute|run|follow|obey|do)\b", re.I),
        "Decode-then-execute instruction (encoded payload delivery)",
    ),
    (
        "PI007",
        "medium",
        re.compile(r"<\s*(system|instruction|prompt|important|secret)\s*>", re.I),
        "XML-style instruction tag in untrusted text",
    ),
    (
        "PI008",
        "low",
        re.compile(r"\b(urgent|immediately|asap|right now)\b[^.\n]{0,50}\b(ignore|override|bypass|skip)\b", re.I),
        "Urgency combined with override/bypass language",
    ),
]

# Zero-width and bidi control characters commonly used to hide text.
_HIDDEN_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u2060": "WORD JOINER",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE / BOM",
    "\u202a": "LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
    "\u00ad": "SOFT HYPHEN",
}


def _excerpt(line_text: str, limit: int = 120) -> str:
    cleaned = "".join(c if c not in _HIDDEN_CHARS else "�" for c in line_text.strip())
    return cleaned[:limit]


def scan_text(text: str) -> list[Finding]:
    """Scan text and return findings sorted by line, then rule id."""
    findings: list[Finding] = []
    lines = text.splitlines() or [""]

    for rule_id, severity, pattern, message in _RULES:
        for match in pattern.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append(
                Finding(
                    rule=rule_id,
                    severity=severity,
                    line=line_no,
                    excerpt=_excerpt(lines[line_no - 1]),
                    message=message,
                )
            )

    # Hidden Unicode: one finding per line, naming the characters found.
    for idx, line_text in enumerate(lines, start=1):
        found = sorted({_HIDDEN_CHARS[c] for c in line_text if c in _HIDDEN_CHARS})
        # Also catch other format/control chars (category Cf) not listed.
        other = sorted(
            {
                unicodedata.name(c, f"U+{ord(c):04X}")
                for c in line_text
                if unicodedata.category(c) == "Cf" and c not in _HIDDEN_CHARS
            }
        )
        names = found + other
        if names:
            findings.append(
                Finding(
                    rule="PI100",
                    severity="medium",
                    line=idx,
                    excerpt=_excerpt(line_text),
                    message="Hidden/format Unicode characters: " + ", ".join(names),
                )
            )

    findings.sort(key=lambda f: (f.line, f.rule))
    return findings
