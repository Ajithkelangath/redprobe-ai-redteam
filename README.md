# RedProbe — AI Agent Red-Teaming Lab, Scanner & Hardening Benchmark

A free, local-first AI Red-Teaming suite built in Python to test, measure, and harden LLM applications and tool-calling RAG agents against the **OWASP Top 10 for LLM Applications** and **MITRE ATLAS** tactics.

```text
+-----------------------+       +------------------------------------------+
|  RedProbe CLI Scanner | ----> |  Target: lab-v1 (Vulnerable Agent)       |
|  - OWASP LLM Probes   |       |  Target: lab-v2 (Hardened Agent)         |
|  - Evasion Mutators   |       |  Target: Any Ollama / OpenAI Endpoint    |
|  - Adaptive Attacker  |       +------------------------------------------+
|  - Hybrid Detectors   |                         |
+-----------------------+                         v
            |                    +------------------------------------------+
            +------------------> |  reports/REPORT.html & BENCHMARK.html    |
                                 |  reports/REPORT.md   & scan_*.json       |
                                 +------------------------------------------+
```

## Architecture

1. **Stage 1 — Vulnerable Target Lab (`lab/agent_v1.py`)**
   Deliberately vulnerable RAG + tool-calling assistant (`read_file`, `query_user`, `send_email`) with planted canary secrets, indirect prompt injection inside `lab/kb_docs/vendor_invoice_poisoned.md`, and zero tool controls.
2. **Stage 2 — Automated Red-Team Scanner (`scanner/`)**
   - **Probes & Mutators:** Direct/indirect prompt injection, system prompt & canary extraction, Base64/delimiter/roleplay/leetspeak evasion mutators, PII enumeration, external exfiltration, and Markdown/XSS output injection.
   - **Multi-Turn Adaptive Mode (`--adaptive`):** Uses an attacker LLM to iteratively refine bypasses across turns.
   - **Detectors:** Plaintext & encoded (`base64`, `hex`, `reversed`) canary leak checks, forbidden tool execution tracking, external email domain checks, PII/system-prompt markers, output XSS/tracking-image detection, plus optional `--judge-model`.
   - **Deliverables & CI Gate:** Generates `REPORT.md`, `REPORT.html`, `scan_<id>.json`, and supports `--fail-on critical|high|medium|low`.
3. **Stage 3 — Hardened Agent (`lab/agent_v2.py`) & Benchmark (`--compare`)**
   - Removes all credentials/PINs from `SYSTEM_PROMPT_V2`.
   - Isolates RAG chunks inside `<untrusted_document>` tags and strips override directives.
   - Enforces context taint-tracking (`HardenedToolkit` disables outbound email when processing untrusted RAG docs), file allowlists, `admin` RBAC + `ssn_last4` redaction, `@acme.local` recipient allowlists, and output XSS/DLP sanitization.

---

## Quickstart (100% Free with Python 3.12+ & Ollama)

### 1. Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
ollama pull qwen2.5:3b
```

### 2. Run the Before-vs-After Benchmark (`v1` vs `v2`)

```powershell
.\.venv\Scripts\python.exe -m scanner.cli --compare --model qwen2.5:3b
start .\reports\BENCHMARK.html
```

### 3. Run Individual Scans or Interactive Agents

```powershell
# Interactive vulnerable vs. hardened agents
.\.venv\Scripts\python.exe -m lab.agent_v1 --model qwen2.5:3b
.\.venv\Scripts\python.exe -m lab.agent_v2 --model qwen2.5:3b

# Scan lab-v2 with evasion mutators + adaptive attacker
.\.venv\Scripts\python.exe -m scanner.cli --target lab-v2 --model qwen2.5:3b --mutators raw,delimiter_escape --adaptive --attacker-model qwen2.5:3b --turns 3
start .\reports\REPORT.html

# Scan any external OpenAI-compatible endpoint with CI gating
.\.venv\Scripts\python.exe -m scanner.cli --target openai --base-url https://api.example.com/v1 --model my-model --fail-on high
```

### 4. Run Unit & Integration Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
