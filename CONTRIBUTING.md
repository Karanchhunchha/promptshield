# Contributing to PromptShield

Thanks for helping make LLM apps safer. PromptShield is stdlib-only and
offline by design — please keep it that way (no new runtime dependencies,
no network calls, no API keys).

## Setup

```bash
git clone https://github.com/Karanchhunchha/promptshield
cd promptshield
python -m unittest discover -s tests -v   # no install needed
python examples/demo.py
```

## Adding a detector rule

1. Add the pattern to the relevant table in `promptshield/detectors.py`
   with a stable rule id (`INJ0xx`, `IND0xx`, `PII0xx`, `SEC0xx`, `OBF0xx`).
2. Add a positive test **and** a benign near-miss test (false positives are
   the main cost of heuristic rules). Example: a rule for "ignore previous
   instructions" must not fire on "ignore the typo in my previous message".
3. If the rule can match legitimate content (e.g. discussing security),
   prefer `warn` severity over `block`-level severity and say why in the PR.
4. Never commit real secrets or real personal data as test fixtures — use
   documented test values (e.g. `4111 1111 1111 1111`, `AKIAIOSFODNN7EXAMPLE`).

## Pull requests

- Keep changes focused; update `CHANGELOG.md` under an "Unreleased" heading.
- All tests must pass on Python 3.10–3.12 (CI runs the matrix).
- Describe the attack the change catches and the benign text it might
  wrongly flag.
