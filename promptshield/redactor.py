"""Mask finding spans in the original text."""
from __future__ import annotations

from .models import Finding


def _mask(finding: Finding, original: str) -> str:
    snippet = original[finding.span[0]:finding.span[1]]
    # Keep a hint of shape for emails (a***@example.com) without the identity.
    if finding.rule_id.endswith("PII001") and "@" in snippet:
        local, _, domain = snippet.partition("@")
        return f"{local[:1]}***@{domain}"
    return f"[REDACTED:{finding.category.upper()}]"


def redact_text(text: str, findings: list[Finding]) -> str:
    """Replace every finding span with a mask; overlapping spans merge."""
    if not findings:
        return text
    spans = sorted(findings, key=lambda f: (f.span[0], -(f.span[1] - f.span[0])))
    out, cursor = [], 0
    for f in spans:
        start, end = f.span
        if end <= cursor:  # already covered by an earlier, wider span
            continue
        start = max(start, cursor)
        out.append(text[cursor:start])
        out.append(_mask(f, text))
        cursor = end
    out.append(text[cursor:])
    return "".join(out)
