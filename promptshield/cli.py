"""Command line interface.

Exit codes (CI-friendly):
    0  allow          1  warn or redact       2  block       3  usage/IO error
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .guard import PromptShield
from .policy import Policy, validate_policy

EXIT = {"allow": 0, "warn": 1, "redact": 1, "block": 2}


def _read_input(path: str | None) -> str:
    if path and path != "-":
        return Path(path).read_text(encoding="utf-8")
    return sys.stdin.read()


def _shield(policy_path: str | None, audit: str | None) -> PromptShield:
    return PromptShield(policy=policy_path, audit_path=audit)


def _print_decision(decision, as_json: bool) -> None:
    if as_json:
        print(json.dumps(decision.to_dict(mask_evidence=True), indent=2))
        return
    print(f"action: {decision.action}  score: {decision.score}  "
          f"findings: {len(decision.findings)}")
    for f in decision.findings:
        print(f"  [{f.severity.name.lower():8}] {f.rule_id} {f.category}: "
              f"{f.message} (span {f.span[0]}-{f.span[1]})")
    for reason in decision.reasons:
        print(f"  reason: {reason}")
    if decision.redacted_text is not None:
        print(f"redacted: {decision.redacted_text}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="promptshield",
                                description="LLM input/output firewall (offline, heuristic).")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan text (file or stdin) and report a decision")
    scan.add_argument("file", nargs="?", help="file to scan; omit or '-' for stdin")
    scan.add_argument("--source", choices=["user", "retrieved", "output"], default="user")
    scan.add_argument("--policy", help="JSON policy file")
    scan.add_argument("--audit", help="append decision to this JSONL audit log")
    scan.add_argument("--json", action="store_true", help="machine-readable output")

    redact = sub.add_parser("redact", help="print text with PII/secrets masked")
    redact.add_argument("file", nargs="?", help="file to redact; omit or '-' for stdin")
    redact.add_argument("--policy", help="JSON policy file")

    check = sub.add_parser("check-policy", help="validate a JSON policy file")
    check.add_argument("file", help="policy JSON file")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "check-policy":
            data = json.loads(Path(args.file).read_text(encoding="utf-8"))
            errors = validate_policy(data)
            if errors:
                for e in errors:
                    print(f"invalid: {e}", file=sys.stderr)
                return 3
            policy = Policy.from_dict(data)
            print(f"policy OK: {len(policy.rules)} rule(s), "
                  f"default={policy.default_action}, "
                  f"allowlist={len(policy.allowlist)}")
            return 0

        text = _read_input(args.file)
        shield = _shield(getattr(args, "policy", None), getattr(args, "audit", None))
        if args.command == "redact":
            decision = shield.guard_input(text)
            print(decision.redacted_text if decision.redacted_text is not None else text,
                  end="" if text.endswith("\n") else "\n")
            return EXIT[decision.action]

        # scan
        if args.source == "retrieved":
            decision = shield.guard_retrieved(text)
        elif args.source == "output":
            decision = shield.guard_output(text)
        else:
            decision = shield.guard_input(text)
        _print_decision(decision, args.json)
        return EXIT[decision.action]
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
