"""Middleware helpers: guard input, retrieved content, output, tool calls."""
from __future__ import annotations

import functools
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLog
from .detectors import scan
from .models import BlockedError, Decision
from .policy import Policy


class PromptShield:
    """Stateful guard bound to one policy (and optional audit log)."""

    def __init__(self, policy: Policy | dict | str | Path | None = None,
                 audit_path: str | Path | None = None):
        if policy is None:
            self.policy = Policy.default()
        elif isinstance(policy, Policy):
            self.policy = policy
        elif isinstance(policy, dict):
            self.policy = Policy.from_dict(policy)
        else:
            self.policy = Policy.from_file(policy)
        self.audit = AuditLog(audit_path) if audit_path else None

    def _decide(self, text: str, source: str, context: str | None = None) -> Decision:
        decision = self.policy.evaluate(
            text, scan(text, source=source, context=context), source=source)
        if self.audit:
            self.audit.write(decision)
        return decision

    def guard_input(self, text: str) -> Decision:
        """Check direct user input before it reaches the model."""
        return self._decide(text, "user")

    def guard_retrieved(self, text: str) -> Decision:
        """Check RAG / web / tool content for indirect injection."""
        return self._decide(text, "retrieved")

    def guard_output(self, text: str, context: str | None = None) -> Decision:
        """Check model output for secret/PII leakage before showing it.

        ``context`` (system prompt / retrieved docs) enables verbatim-echo
        and context-secret-reappearance checks.
        """
        return self._decide(text, "output", context=context)

    def guard_tool(self, _fn: Callable | None = None, *, raise_on_block: bool = True):
        """Decorator: scan string arguments of an agent tool call.

        Blocked calls raise :class:`BlockedError` (or return the Decision
        when ``raise_on_block=False``); redact-action arguments are masked
        before the tool runs.
        """
        def decorate(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                new_args, new_kwargs = list(args), dict(kwargs)
                for container, is_kw in ((new_args, False), (new_kwargs, True)):
                    items = container.items() if is_kw else enumerate(container)
                    for key, value in list(items):
                        if not isinstance(value, str):
                            continue
                        decision = self.guard_input(value)
                        if decision.blocked:
                            if raise_on_block:
                                raise BlockedError(decision)
                            return decision
                        if decision.action == "redact" and decision.redacted_text:
                            container[key] = decision.redacted_text
                return fn(*new_args, **new_kwargs)
            return wrapper
        return decorate(_fn) if _fn is not None else decorate


_default = PromptShield()


def guard_input(text: str, policy: Policy | None = None) -> Decision:
    return (PromptShield(policy) if policy else _default).guard_input(text)


def guard_retrieved(text: str, policy: Policy | None = None) -> Decision:
    return (PromptShield(policy) if policy else _default).guard_retrieved(text)


def guard_output(text: str, context: str | None = None,
                 policy: Policy | None = None) -> Decision:
    return (PromptShield(policy) if policy else _default).guard_output(text, context=context)
