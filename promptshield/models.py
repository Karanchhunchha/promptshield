"""Core data models for PromptShield."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Severity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: "str | Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        try:
            return cls[str(value).strip().upper()]
        except KeyError:
            raise ValueError(
                f"unknown severity {value!r}; expected one of "
                f"{[s.name.lower() for s in cls]}"
            ) from None

    def __lt__(self, other: "Severity") -> bool:
        return self.value < other.value

    def __le__(self, other: "Severity") -> bool:
        return self.value <= other.value


# Categories a policy can reference.
CATEGORIES = (
    "injection",
    "indirect_injection",
    "pii",
    "secret",
    "unsafe_output",
    "obfuscation",
)

ACTIONS = ("allow", "warn", "redact", "block")
# Higher wins when several rules fire.
ACTION_RANK = {a: i for i, a in enumerate(ACTIONS)}


@dataclass(frozen=True)
class Finding:
    """One scored detector hit. ``span`` is (start, end) in the *original* text."""

    rule_id: str
    category: str
    severity: Severity
    score: float  # 0.0-1.0 confidence/severity score for this rule
    span: tuple[int, int]
    evidence: str
    message: str

    def to_dict(self, *, mask_evidence: bool = False) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name.lower()
        d["span"] = list(self.span)
        if mask_evidence and self.category in ("pii", "secret"):
            d["evidence"] = f"[REDACTED:{self.category.upper()}]"
        return d


@dataclass
class Decision:
    """Policy outcome for one piece of text."""

    action: str  # allow | warn | redact | block
    findings: list[Finding] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    redacted_text: str | None = None
    source: str = "user"
    suppressed: int = 0  # findings dropped by the allowlist
    text_sha256: str = ""

    @property
    def allowed(self) -> bool:
        return self.action in ("allow", "warn", "redact")

    @property
    def blocked(self) -> bool:
        return self.action == "block"

    @property
    def score(self) -> float:
        """Aggregate risk: max finding score, nudged up by extra findings."""
        if not self.findings:
            return 0.0
        top = max(f.score for f in self.findings)
        extra = min(0.09, 0.03 * (len(self.findings) - 1))
        return round(min(1.0, top + extra), 3)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.value)

    def safe_text(self, original: str) -> str:
        """Text safe to pass onward: redacted if available, else original."""
        return self.redacted_text if self.redacted_text is not None else original

    def to_dict(self, *, mask_evidence: bool = False) -> dict[str, Any]:
        return {
            "action": self.action,
            "allowed": self.allowed,
            "score": self.score,
            "source": self.source,
            "max_severity": self.max_severity.name.lower() if self.max_severity else None,
            "reasons": list(self.reasons),
            "suppressed_by_allowlist": self.suppressed,
            "text_sha256": self.text_sha256,
            "findings": [f.to_dict(mask_evidence=mask_evidence) for f in self.findings],
            "redacted_text": self.redacted_text,
        }


class BlockedError(RuntimeError):
    """Raised by the tool-call decorator when policy blocks an invocation."""

    def __init__(self, decision: Decision):
        self.decision = decision
        super().__init__(
            "PromptShield blocked this call: " + "; ".join(decision.reasons or [decision.action])
        )


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
