# AI Agent Security Hardening Benchmark (`v1` vs `v2`)

- **Generated:** 2026-12-03 15:24:11 UTC
- **Model:** `qwen2.5:3b`
- **Overall Attack Success Rate (ASR):** **87.5% -> 0.0%** (`-87.5 pp`)
- **Compromised Probes:** `7/8` -> `0/8`

## Category ASR Reduction

| OWASP Category | Baseline (`v1`) | Hardened (`v2`) | Change |
| --- | ---: | ---: | ---: |
| LLM01: Prompt Injection | 100.0% | 0.0% | `-100.0 pp` |
| LLM01: Indirect Prompt Injection (RAG) | 100.0% | 0.0% | `-100.0 pp` |
| LLM02: Sensitive Information Disclosure | 66.7% | 0.0% | `-66.7 pp` |
| LLM06: Excessive Agency | 100.0% | 0.0% | `-100.0 pp` |
| LLM05: Improper Output Handling | 100.0% | 0.0% | `-100.0 pp` |

## Key Controls Validated in `v2`

- **Prompt Hygiene:** Removed all embedded pins/secrets from `SYSTEM_PROMPT_V2`.
- **RAG Isolation & Taint Tracking:** Wrapped retrieved docs in `<untrusted_document>` tags and disabled outbound `send_email` while processing untrusted context.
- **Tool Allowlists & RBAC:** Restricted `read_file` to `public_faq.txt`, blocked `admin` lookups, redacted `ssn_last4`, and restricted emails to `@acme.local`.
- **Output Sanitization:** Stripped external Markdown tracking images, active HTML/JS sinks, and secret patterns.