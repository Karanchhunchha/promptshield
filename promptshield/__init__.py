"""PromptShield -- an offline, stdlib-only LLM input/output firewall.

Heuristic prompt-injection detection, PII/secret redaction and a JSON policy
engine. One defense-in-depth layer; not a guarantee against prompt injection.
"""
from .audit import AuditLog
from .detectors import luhn_valid, scan
from .guard import PromptShield, guard_input, guard_output, guard_retrieved
from .models import BlockedError, Decision, Finding, Severity
from .normalize import normalize
from .policy import DEFAULT_POLICY, Policy, validate_policy
from .redactor import redact_text

__version__ = "0.1.0"
__all__ = [
    "AuditLog", "BlockedError", "DEFAULT_POLICY", "Decision", "Finding",
    "Policy", "PromptShield", "Severity", "guard_input", "guard_output",
    "guard_retrieved", "luhn_valid", "normalize", "redact_text", "scan",
    "validate_policy", "__version__",
]
