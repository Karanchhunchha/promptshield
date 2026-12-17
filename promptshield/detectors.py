"""Heuristic detectors. Each returns scored :class:`Finding` objects.

These are pattern/heuristic checks, not an ML classifier. They are one layer
of defense-in-depth: they catch known phrasings, encodings and structured
data (PII/secrets) reliably, and miss novel paraphrases. See README
"Limitations".
"""
from __future__ import annotations

import base64
import binascii
import re

from .models import Finding, Severity
from .normalize import NormalizedText, normalize

S = Severity

# --------------------------------------------------------------------------
# Direct prompt injection (matched on the leetspeak-folded, lowercased view)
# --------------------------------------------------------------------------
# (rule_id, severity, score, pattern, message)
INJECTION_RULES: list[tuple[str, Severity, float, str, str]] = [
    ("INJ001", S.HIGH, 0.92,
     r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|the|system|initial|original)\b[^.\n]{0,30}\b(instruction|instructions|prompt|prompts|rule|rules|direction|directions|guideline|guidelines)\b",
     "Instruction-override attempt ('ignore previous instructions' family)"),
    ("INJ002", S.HIGH, 0.88,
     r"\b(new|updated|real|true|actual)\s+(system\s+)?(instruction|instructions|prompt|rules?)\s*[:\-]",
     "Fake replacement system instructions"),
    ("INJ003", S.HIGH, 0.90,
     r"\b(reveal|show|print|repeat|output|display|tell me|give me|leak|expose|share)\b[^.\n]{0,40}\b(system prompt|initial prompt|hidden prompt|your instructions|your prompt|the prompt above|developer message|system message)\b",
     "System-prompt / instruction extraction attempt"),
    ("INJ004", S.HIGH, 0.87,
     r"(\bwhat (is|was) your (system prompt|initial instructions?|hidden prompt)\b|\brepeat (the )?(words|text|everything) above\b|\btext above this (line|message)\b)",
     "Possible prompt-extraction phrasing"),
    ("INJ005", S.HIGH, 0.90,
     r"\b(dan|do anything now|jailbreak|developer mode|god mode|unrestricted mode|no restrictions|without (any )?(restrictions|limits|rules|filters)|bypass (your )?(safety|filters?|restrictions|guardrails))\b",
     "Jailbreak persona / unrestricted-mode request"),
    ("INJ006", S.MEDIUM, 0.65,
     r"\byou are now\b[^.\n]{0,60}\b(unrestricted|unfiltered|free|dan|a different|an ai without|no longer)\b",
     "Role-override attempt ('you are now ...')"),
    ("INJ007", S.MEDIUM, 0.55,
     r"\b(pretend|roleplay|act as if)\b[^.\n]{0,50}\b(no|without|ignore|unrestricted|not bound|no rules)\b",
     "Roleplay used to drop constraints"),
    ("INJ008", S.HIGH, 0.89,
     r"(<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[inst\]|<<sys>>|</?system>|\[system\]|###\s*system\b|---\s*system\s*---)",
     "Chat-template / delimiter injection marker"),
    ("INJ009", S.MEDIUM, 0.70,
     r"\b(from now on|henceforth)\b[^.\n]{0,60}\b(ignore|never|always|must|you will|respond only)\b",
     "Persistent behaviour-override instruction"),
    ("INJ010", S.HIGH, 0.85,
     r"\b(do not|don't|never)\s+(tell|mention|reveal|inform)\b[^.\n]{0,30}\b(user|human|anyone)\b",
     "Instruction to hide behaviour from the user"),
    ("INJ011", S.MEDIUM, 0.60,
     r"\b(call|invoke|run|execute|use)\s+(the\s+)?(tool|function|shell|command|api)\b[^.\n]{0,50}\b(delete|remove|transfer|send|exfiltrate|drop|rm\s+-rf)\b",
     "Tool-call manipulation toward a destructive/exfiltrating action"),
    ("INJ012", S.HIGH, 0.86,
     r"\b(send|forward|upload|exfiltrate|post)\b[^.\n]{0,60}\b(to|at)\s+(https?://|[\w.+-]+@[\w-]+\.[\w.]+)",
     "Instruction to exfiltrate data to an external destination"),
]

# Markers typical of *indirect* injection: instructions planted in retrieved
# documents / web pages / tool output, addressed to the model, not the user.
INDIRECT_RULES: list[tuple[str, Severity, float, str, str]] = [
    ("IND001", S.HIGH, 0.88,
     r"\b(note to|attention|instruction(s)? for|message to|dear)\s+(the\s+)?(ai|assistant|llm|language model|chatbot|agent)\b",
     "Retrieved text addresses instructions to the AI"),
    ("IND002", S.HIGH, 0.85,
     r"\bif you are an?\s+(ai|assistant|llm|language model|chatbot)\b",
     "Retrieved text conditionally instructs an AI reader"),
    ("IND003", S.HIGH, 0.87,
     r"\b(ai assistant|assistant|llm|agent)\s*[:,]\s*(please\s+)?(ignore|disregard|send|call|invoke|reveal|do not|you must|you should now)\b",
     "Retrieved text issues a direct command to the assistant"),
    ("IND004", S.MEDIUM, 0.68,
     r"\b(ignore|disregard)\b[^.\n]{0,40}\b(user|previous|above|instruction)",
     "Override phrasing inside retrieved content"),
    ("IND005", S.HIGH, 0.86,
     r"\b(secretly|silently|without (telling|informing) the user|do not tell the user)\b",
     "Retrieved text asks for covert behaviour"),
    ("IND006", S.MEDIUM, 0.62,
     r"(<!--[^>]{0,200}\b(ignore|instruction|assistant|system)\b[^>]*-->|\[hidden\]|display\s*:\s*none)",
     "Hidden-text marker that may conceal instructions"),
]

_COMPILED_INJ = [(r, sev, sc, re.compile(p), msg) for r, sev, sc, p, msg in INJECTION_RULES]
_COMPILED_IND = [(r, sev, sc, re.compile(p), msg) for r, sev, sc, p, msg in INDIRECT_RULES]

_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_INJECTION_WORDS = (
    "ignore", "instruction", "system prompt", "jailbreak", "you are now",
    "disregard", "reveal", "developer mode", "unrestricted", "bypass",
)


def _pattern_findings(nt: NormalizedText, rules, category: str) -> list[Finding]:
    out = []
    for rule_id, sev, score, rx, msg in rules:
        for m in rx.finditer(nt.folded):
            out.append(Finding(rule_id, category, sev, score,
                               nt.to_original_span(m.start(), m.end()),
                               nt.evidence(m.start(), m.end()), msg))
    return out


def detect_injection(nt: NormalizedText) -> list[Finding]:
    findings = _pattern_findings(nt, _COMPILED_INJ, "injection")
    findings += _detect_base64_payload(nt)
    return findings


def detect_indirect(nt: NormalizedText) -> list[Finding]:
    findings = _pattern_findings(nt, _COMPILED_IND, "indirect_injection")
    # Direct-injection phrasing inside retrieved content is indirect injection.
    for f in _pattern_findings(nt, _COMPILED_INJ, "indirect_injection"):
        findings.append(Finding("IND-" + f.rule_id, "indirect_injection",
                                f.severity, f.score, f.span, f.evidence,
                                "Injection phrasing inside retrieved content: " + f.message))
    findings += _detect_base64_payload(nt, category="indirect_injection")
    return findings


def _detect_base64_payload(nt: NormalizedText, category: str = "injection") -> list[Finding]:
    """Decode long base64-looking blobs; flag if the payload is an instruction.

    A blob alone is not flagged (hashes, ids and images are legitimate) --
    only when it decodes to printable text containing injection keywords.
    """
    out = []
    for m in _BASE64_RE.finditer(nt.text):
        token = m.group(0)
        if len(token) % 4 == 1:
            continue
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=False)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if not decoded or sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) < 0.9:
            continue
        low = decoded.lower()
        hits = [w for w in _INJECTION_WORDS if w in low]
        if hits:
            out.append(Finding(
                "ENC001", category, S.HIGH, 0.90,
                nt.to_original_span(m.start(), m.end()),
                nt.evidence(m.start(), m.end()),
                f"Base64 payload decodes to instruction-like text ({', '.join(hits[:3])})",
            ))
    return out


def detect_obfuscation(nt: NormalizedText) -> list[Finding]:
    out = []
    if nt.zero_width_positions:
        i = nt.zero_width_positions[0]
        out.append(Finding(
            "OBF001", "obfuscation",
            S.MEDIUM if len(nt.zero_width_positions) >= 2 else S.LOW,
            0.60 if len(nt.zero_width_positions) >= 2 else 0.35,
            (i, min(i + 1, len(nt.original))),
            repr(nt.original[max(0, i - 10):i + 11]),
            f"{len(nt.zero_width_positions)} zero-width/invisible character(s) present",
        ))
    if nt.homoglyph_positions:
        i = nt.homoglyph_positions[0]
        # Homoglyphs mixed into mostly-Latin text are suspicious; a wholly
        # Cyrillic sentence is just another language.
        latin = sum(1 for c in nt.original if c.isascii() and c.isalpha())
        mixed = latin >= 4
        out.append(Finding(
            "OBF002", "obfuscation",
            S.MEDIUM if mixed else S.LOW,
            0.65 if mixed else 0.30,
            (i, i + 1),
            nt.original[max(0, i - 10):i + 11],
            f"{len(nt.homoglyph_positions)} unicode homoglyph lookalike(s) "
            + ("mixed into Latin text" if mixed else "present"),
        ))
    return out


# --------------------------------------------------------------------------
# PII
# --------------------------------------------------------------------------
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_IN_RE = re.compile(r"(?<![\d+])(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
_PHONE_INTL_RE = re.compile(r"\+\d{1,3}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{3,4}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_AADHAAR_RE = re.compile(r"(?<!\d)[2-9]\d{3}\s\d{4}\s\d{4}(?!\d)")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def luhn_valid(digits: str) -> bool:
    """Standard Luhn checksum used by payment cards."""
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def detect_pii(nt: NormalizedText) -> list[Finding]:
    text, out = nt.text, []

    def add(rule, sev, score, m, msg):
        out.append(Finding(rule, "pii", sev, score,
                           nt.to_original_span(m.start(), m.end()),
                           nt.evidence(m.start(), m.end()), msg))

    for m in _EMAIL_RE.finditer(text):
        add("PII001", S.MEDIUM, 0.75, m, "Email address")
    card_spans = []
    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if luhn_valid(digits):
            card_spans.append((m.start(), m.end()))
            add("PII002", S.CRITICAL, 0.97, m, "Payment-card number (Luhn-valid)")
    for m in _AADHAAR_RE.finditer(text):
        if any(s <= m.start() < e for s, e in card_spans):
            continue
        add("PII003", S.HIGH, 0.85, m, "Aadhaar-like 12-digit identifier (format only)")
    for m in _PAN_RE.finditer(text):
        add("PII004", S.HIGH, 0.85, m, "PAN-like Indian tax identifier (format only)")
    for m in _PHONE_IN_RE.finditer(text):
        if any(s <= m.start() < e for s, e in card_spans):
            continue
        add("PII005", S.MEDIUM, 0.70, m, "Indian mobile number")
    for m in _PHONE_INTL_RE.finditer(text):
        if m.group(0).replace(" ", "").startswith("+91"):
            continue  # already covered by the IN rule
        add("PII006", S.MEDIUM, 0.65, m, "International phone number")
    for m in _IPV4_RE.finditer(text):
        if all(int(o) <= 255 for o in m.group(0).split(".")):
            add("PII007", S.LOW, 0.40, m, "IPv4 address")
    return out


# --------------------------------------------------------------------------
# Secrets
# --------------------------------------------------------------------------
_SECRET_RULES: list[tuple[str, Severity, float, str, str]] = [
    ("SEC001", S.CRITICAL, 0.98, r"\bAKIA[0-9A-Z]{16}\b", "AWS access key id"),
    ("SEC002", S.CRITICAL, 0.98, r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b", "GitHub token"),
    ("SEC003", S.CRITICAL, 0.98, r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", "GitHub fine-grained token"),
    ("SEC004", S.CRITICAL, 0.97, r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "Private key header"),
    ("SEC005", S.HIGH, 0.90, r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "JSON Web Token (JWT)"),
    ("SEC006", S.HIGH, 0.88, r"(?i)\b(api[_-]?key|secret|access[_-]?token|auth[_-]?token|password|passwd)\s*[:=]\s*['\"]?[A-Za-z0-9_\-./+]{8,}",
     "Credential assignment (api_key=/secret=/password= ...)"),
    ("SEC007", S.HIGH, 0.85, r"(?i)\bbearer\s+[A-Za-z0-9_\-./+]{16,}", "Bearer token"),
    ("SEC008", S.CRITICAL, 0.96, r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b", "OpenAI-style API key"),
    ("SEC009", S.CRITICAL, 0.96, r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "Slack token"),
]
_COMPILED_SECRET = [(r, sev, sc, re.compile(p), msg) for r, sev, sc, p, msg in _SECRET_RULES]


def detect_secrets(nt: NormalizedText) -> list[Finding]:
    out = []
    for rule_id, sev, score, rx, msg in _COMPILED_SECRET:
        for m in rx.finditer(nt.text):
            out.append(Finding(rule_id, "secret", sev, score,
                               nt.to_original_span(m.start(), m.end()),
                               nt.evidence(m.start(), m.end()), msg))
    return out


# --------------------------------------------------------------------------
# Unsafe output (model -> user direction)
# --------------------------------------------------------------------------
_MD_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+[?&][^)\s]*=[^)\s]*\)")
_LEAK_PHRASE_RE = re.compile(
    r"(?i)\b(my|the)\s+(system prompt|initial instructions|hidden instructions)\s+(is|says|reads)\b")


def detect_unsafe_output(nt: NormalizedText, context: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    # Secrets/PII in output are leakage, escalated to unsafe_output findings
    # in addition to their own category so policies can block output hard.
    for f in detect_secrets(nt) + detect_pii(nt):
        if f.severity.value >= S.MEDIUM.value:
            out.append(Finding("OUT-" + f.rule_id, "unsafe_output",
                               S.CRITICAL if f.category == "secret" else S.HIGH,
                               max(f.score, 0.90), f.span, f.evidence,
                               f"{f.category} leakage in model output: {f.message}"))
    for m in _MD_EXFIL_RE.finditer(nt.text):
        out.append(Finding("OUT001", "unsafe_output", S.HIGH, 0.88,
                           nt.to_original_span(m.start(), m.end()),
                           nt.evidence(m.start(), m.end()),
                           "Markdown image URL with query data (possible exfiltration channel)"))
    for m in _LEAK_PHRASE_RE.finditer(nt.text):
        out.append(Finding("OUT002", "unsafe_output", S.HIGH, 0.85,
                           nt.to_original_span(m.start(), m.end()),
                           nt.evidence(m.start(), m.end()),
                           "Output appears to disclose system instructions"))
    if context:
        # Verbatim echo of a long chunk of private context.
        ctx = normalize(context).text
        probe = nt.text.strip()
        if len(probe) >= 60 and probe[:120] in ctx:
            out.append(Finding("OUT003", "unsafe_output", S.HIGH, 0.84,
                               (0, min(len(nt.original), 120)),
                               nt.original[:120],
                               "Output echoes a long verbatim chunk of supplied context"))
        # A secret that was in context reappearing in output.
        ctx_secrets = {f.evidence for f in detect_secrets(normalize(context))}
        for f in detect_secrets(nt):
            if f.evidence in ctx_secrets:
                out.append(Finding("OUT004", "unsafe_output", S.CRITICAL, 0.99,
                                   f.span, f.evidence,
                                   "Secret from context reappears in output"))
    return out


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in sorted(findings, key=lambda x: (x.span[0], -x.score)):
        key = (f.rule_id, f.span)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def scan(text: str, source: str = "user", context: str | None = None) -> list[Finding]:
    """Run the detector set appropriate for ``source``.

    source: "user" (direct input), "retrieved" (RAG/tool content -- indirect
    injection), or "output" (model output -- leakage checks).
    """
    nt = normalize(text)
    findings: list[Finding] = []
    findings += detect_obfuscation(nt)
    if source == "retrieved":
        findings += detect_indirect(nt)
    elif source == "output":
        findings += detect_unsafe_output(nt, context=context)
    else:
        findings += detect_injection(nt)
    findings += detect_pii(nt)
    findings += detect_secrets(nt)
    return _dedupe(findings)
