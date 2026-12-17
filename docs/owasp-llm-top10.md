# OWASP Top 10 for LLM Applications — PromptShield mapping

How PromptShield relates to the
[OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
(2025 edition). "Helps" means one heuristic layer of defense-in-depth — it
does not by itself remediate the risk.

| OWASP risk | PromptShield coverage |
|---|---|
| LLM01 Prompt Injection | **Helps.** Direct-injection detectors (`INJ001`–`INJ012`), indirect-injection detectors for retrieved content (`IND001`–`IND006`), normalization against zero-width/homoglyph/leetspeak/base64 obfuscation, policy block/warn. |
| LLM02 Sensitive Information Disclosure | **Helps.** PII + secret detectors on input and output, redaction, output-leakage and context-echo checks (`OUT-*`), audit log that stores hashes, not raw text. |
| LLM03 Supply Chain | No coverage. Pin/verify models, datasets and dependencies elsewhere. |
| LLM04 Data and Model Poisoning | No coverage (training-time risk). Indirect-injection checks reduce impact of poisoned *retrieved* content at inference time only. |
| LLM05 Improper Output Handling | **Helps partially.** `guard_output` flags secret/PII leakage and markdown-image exfiltration before output reaches users/downstream systems. Output still needs context-appropriate encoding (HTML/SQL/shell) in your app. |
| LLM06 Excessive Agency | **Helps partially.** Tool-call decorator scans arguments and blocks/redacts before execution; exfiltration/tool-manipulation phrasing is flagged. Least-privilege tool design and human approval remain your responsibility. |
| LLM07 System Prompt Leakage | **Helps.** Extraction-phrasing detectors (`INJ003`, `INJ004`) and output disclosure checks (`OUT002`–`OUT004`). Do not put secrets in system prompts regardless. |
| LLM08 Vector and Embedding Weaknesses | No coverage of the vector store itself. `guard_retrieved` mitigates injected instructions *inside* retrieved chunks. |
| LLM09 Misinformation | No coverage. Grounding, citations and evaluation are separate controls. |
| LLM10 Unbounded Consumption | No coverage. Rate limits, token budgets and timeouts belong in your serving layer. |
