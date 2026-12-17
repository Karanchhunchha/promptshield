# Changelog

All notable changes to PromptShield are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-17

### Added
- Direct prompt-injection detectors: instruction override, system-prompt
  extraction, jailbreak personas, delimiter/chat-template markers,
  exfiltration and tool-manipulation phrasing.
- Indirect-injection detectors for retrieved/RAG content (instructions
  addressed to the AI, hidden HTML comments, covert-behaviour requests).
- Normalization pipeline: unicode NFKC, zero-width stripping, Cyrillic/Greek
  homoglyph folding, leetspeak folding, base64 payload decode-check, with
  span mapping back to the original text.
- PII detectors: email, Indian/international phone, Luhn-valid payment card,
  Aadhaar-like and PAN-like identifiers, IPv4.
- Secret detectors: AWS keys, GitHub tokens, JWTs, private-key headers,
  generic `api_key=` assignments, bearer tokens, OpenAI-style and Slack tokens.
- Unsafe-output checks: secret/PII leakage, markdown-image exfiltration,
  system-instruction disclosure, verbatim context echo.
- JSON policy engine (allow/warn/redact/block per category + severity),
  allowlist (exact + regex), redactor, JSONL audit log without raw text.
- `PromptShield` middleware: `guard_input`, `guard_retrieved`,
  `guard_output`, tool-call decorator.
- CLI `promptshield scan|redact|check-policy` with CI exit codes
  (0 allow, 1 warn/redact, 2 block, 3 error); `python -m promptshield`.
- Examples (attack/benign sets, demo with false-positive check), OWASP LLM
  Top-10 mapping, 51 unit tests, GitHub Actions CI.
