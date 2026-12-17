"""JSON policy engine: allow / warn / redact / block per category+severity.

Example policy::

    {
      "default_action": "allow",
      "rules": [
        {"category": "injection", "min_severity": "high", "action": "block"},
        {"category": "pii", "min_severity": "medium", "action": "redact"},
        {"category": "secret", "min_severity": "low", "action": "block"}
      ],
      "allowlist": ["support@example.com"],
      "redact_categories": ["pii", "secret"]
    }

Rules are evaluated against every finding; the strongest action wins
(block > redact > warn > allow). Allowlisted evidence (exact string or
``re:<regex>``) suppresses a finding before policy evaluation.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import ACTIONS, ACTION_RANK, CATEGORIES, Decision, Finding, Severity, sha256_text
from .redactor import redact_text

DEFAULT_POLICY: dict = {
    "default_action": "allow",
    "rules": [
        {"category": "injection", "min_severity": "high", "action": "block"},
        {"category": "injection", "min_severity": "medium", "action": "warn"},
        {"category": "indirect_injection", "min_severity": "high", "action": "block"},
        {"category": "indirect_injection", "min_severity": "medium", "action": "warn"},
        {"category": "secret", "min_severity": "low", "action": "block"},
        {"category": "pii", "min_severity": "critical", "action": "block"},
        {"category": "pii", "min_severity": "medium", "action": "redact"},
        {"category": "unsafe_output", "min_severity": "high", "action": "block"},
        {"category": "unsafe_output", "min_severity": "medium", "action": "warn"},
        {"category": "obfuscation", "min_severity": "medium", "action": "warn"},
    ],
    "allowlist": [],
    "redact_categories": ["pii", "secret"],
}


@dataclass
class Rule:
    category: str
    min_severity: Severity
    action: str


@dataclass
class Policy:
    default_action: str = "allow"
    rules: list[Rule] = field(default_factory=list)
    allowlist: list[str] = field(default_factory=list)
    redact_categories: list[str] = field(default_factory=lambda: ["pii", "secret"])

    # -- construction -----------------------------------------------------
    @classmethod
    def default(cls) -> "Policy":
        return cls.from_dict(json.loads(json.dumps(DEFAULT_POLICY)))

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        errors = validate_policy(data)
        if errors:
            raise ValueError("invalid policy: " + "; ".join(errors))
        return cls(
            default_action=data.get("default_action", "allow"),
            rules=[Rule(r["category"], Severity.parse(r.get("min_severity", "low")),
                        r["action"]) for r in data.get("rules", [])],
            allowlist=list(data.get("allowlist", [])),
            redact_categories=list(data.get("redact_categories", ["pii", "secret"])),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> dict:
        return {
            "default_action": self.default_action,
            "rules": [{"category": r.category,
                       "min_severity": r.min_severity.name.lower(),
                       "action": r.action} for r in self.rules],
            "allowlist": list(self.allowlist),
            "redact_categories": list(self.redact_categories),
        }

    # -- evaluation -------------------------------------------------------
    def _allowlisted(self, finding: Finding) -> bool:
        for entry in self.allowlist:
            if entry.startswith("re:"):
                if re.search(entry[3:], finding.evidence):
                    return True
            elif entry == finding.evidence:
                return True
        return False

    def evaluate(self, text: str, findings: list[Finding], source: str = "user") -> Decision:
        kept, suppressed = [], 0
        for f in findings:
            if self._allowlisted(f):
                suppressed += 1
            else:
                kept.append(f)

        action = self.default_action
        reasons: list[str] = []
        for f in kept:
            matched = [r for r in self.rules
                       if r.category == f.category
                       and f.severity.value >= r.min_severity.value]
            if not matched:
                continue
            best = max(matched, key=lambda r: ACTION_RANK[r.action])
            if ACTION_RANK[best.action] > ACTION_RANK[action]:
                action = best.action
            if best.action != "allow":
                reasons.append(
                    f"{f.rule_id} [{f.category}/{f.severity.name.lower()}] "
                    f"{f.message} -> {best.action}")

        redacted = None
        redactable = [f for f in kept if f.category in self.redact_categories]
        if redactable and action in ("redact", "block", "warn"):
            redacted = redact_text(text, redactable)
        if action == "redact" and redacted is None:
            redacted = redact_text(text, kept)

        return Decision(action=action, findings=kept, reasons=reasons,
                        redacted_text=redacted, source=source,
                        suppressed=suppressed, text_sha256=sha256_text(text))


def validate_policy(data) -> list[str]:
    """Return a list of human-readable problems (empty == valid)."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["policy must be a JSON object"]
    if data.get("default_action", "allow") not in ACTIONS:
        errors.append(f"default_action must be one of {ACTIONS}")
    rules = data.get("rules", [])
    if not isinstance(rules, list):
        errors.append("rules must be a list")
        rules = []
    for i, r in enumerate(rules):
        if not isinstance(r, dict):
            errors.append(f"rules[{i}] must be an object")
            continue
        if r.get("category") not in CATEGORIES:
            errors.append(f"rules[{i}].category must be one of {CATEGORIES}")
        if r.get("action") not in ACTIONS:
            errors.append(f"rules[{i}].action must be one of {ACTIONS}")
        try:
            Severity.parse(r.get("min_severity", "low"))
        except ValueError as e:
            errors.append(f"rules[{i}].min_severity: {e}")
    allow = data.get("allowlist", [])
    if not isinstance(allow, list) or not all(isinstance(x, str) for x in allow):
        errors.append("allowlist must be a list of strings")
    else:
        for entry in allow:
            if entry.startswith("re:"):
                try:
                    re.compile(entry[3:])
                except re.error as e:
                    errors.append(f"allowlist regex {entry!r} invalid: {e}")
    rc = data.get("redact_categories", ["pii", "secret"])
    if not isinstance(rc, list) or any(c not in CATEGORIES for c in rc):
        errors.append(f"redact_categories must be a subset of {CATEGORIES}")
    return errors
