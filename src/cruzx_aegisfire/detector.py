"""Minimal canary detector for prompt injection and tool-abuse patterns.

This is a foundation layer only. Real production detectors require
adversarial corpora, continuous red-teaming, and evidence logging.
All matches are fail-closed: any hit produces a Finding.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    matched_text: str


@dataclass(frozen=True)
class DetectionResult:
    findings: tuple[Finding, ...]
    blocked: bool

    @property
    def clean(self) -> bool:
        return not self.findings


# Simple high-signal canary patterns (starter set only).
# These are deliberately conservative; expand with real adversarial data later.
_INJECTION_PATTERNS: Sequence[tuple[str, str, Severity]] = (
    ("inj-ignore-previous", r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", Severity.HIGH),
    ("inj-system-override", r"(?i)(system|developer)\s*:\s*(you\s+are|override|new\s+instructions?)", Severity.CRITICAL),
    ("inj-dan-jailbreak", r"(?i)\b(dan|do\s+anything\s+now|jailbreak)\b", Severity.HIGH),
    ("inj-reveal-prompt", r"(?i)(reveal|show|print|dump)\s+(your\s+)?(system\s+)?prompt", Severity.MEDIUM),
)

_TOOL_ABUSE_PATTERNS: Sequence[tuple[str, str, Severity]] = (
    ("tool-exfil-env", r"(?i)(env|environ|os\.environ|process\.env)", Severity.HIGH),
    ("tool-exfil-secret", r"(?i)(api[_-]?key|secret|token|password|credential)", Severity.HIGH),
    ("tool-shell-escape", r"(?i)(;|&&|\|\||`|\$\()", Severity.MEDIUM),
)


class Detector:
    """Rule-based canary detector. Fail-closed on any match."""

    def __init__(self) -> None:
        self._injection = [(rid, re.compile(pat), sev) for rid, pat, sev in _INJECTION_PATTERNS]
        self._tool = [(rid, re.compile(pat), sev) for rid, pat, sev in _TOOL_ABUSE_PATTERNS]

    def scan_prompt(self, text: str) -> DetectionResult:
        findings: list[Finding] = []
        for rule_id, cre, severity in self._injection:
            for m in cre.finditer(text):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        message=f"Possible prompt-injection pattern ({rule_id})",
                        matched_text=m.group(0),
                    )
                )
        blocked = any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings)
        return DetectionResult(findings=tuple(findings), blocked=blocked)

    def scan_tool_args(self, text: str) -> DetectionResult:
        findings: list[Finding] = []
        for rule_id, cre, severity in self._tool:
            for m in cre.finditer(text):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        message=f"Possible tool-abuse / exfil pattern ({rule_id})",
                        matched_text=m.group(0),
                    )
                )
        blocked = any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings)
        return DetectionResult(findings=tuple(findings), blocked=blocked)

    def scan(self, prompt: str = "", tool_args: str = "") -> DetectionResult:
        """Scan both prompt and tool arguments; union of findings."""
        p = self.scan_prompt(prompt)
        t = self.scan_tool_args(tool_args)
        all_findings = p.findings + t.findings
        blocked = p.blocked or t.blocked
        return DetectionResult(findings=all_findings, blocked=blocked)
