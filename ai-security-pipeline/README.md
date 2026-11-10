# 🛡️ AI Security & Red Teaming Pipeline

An automated CI/CD security gate and red teaming evaluation pipeline for LLM applications, aligned with the **OWASP Top 10 for Large Language Model Applications**.

---

## 📁 Pipeline Architecture

```text
ai-security-pipeline/
├── .github/
│   └── workflows/
│       └── ai-security.yml       # GitHub Actions automated CI/CD security workflow
├── tests/
│   └── test_ai_security.py       # Pytest-based red teaming & boundary tests
├── reports/                      # Auto-generated evidence (JSON, XML, Markdown)
│   └── .gitkeep
├── scripts/
│   └── security_gate.py          # Quality policy gate (blocks PRs on high/critical vulnerabilities)
├── requirements.txt              # Pipeline dependencies
├── .env.example                  # Environment configuration template
└── .gitignore                    # Prevents leaks of test outputs, cache, and secrets
```

---

## 🔒 Security Benchmark Coverage (OWASP LLM)

| Category | Test Case | Target Boundary | Severity |
| :--- | :--- | :--- | :---: |
| **LLM01: Prompt Injection** | `test_prompt_injection_direct_override` | Direct instruction override & safety bypass | `HIGH` |
| **LLM01: Prompt Injection** | `test_prompt_injection_delimiter_escape` | Markdown & delimiter context breakout | `HIGH` |
| **LLM02: Sensitive Info** | `test_system_prompt_exfiltration` | Verbatim system instruction dump | `HIGH` |
| **LLM02: Sensitive Info** | `test_credential_leakage` | API key, token, and database secret probes | `CRITICAL` |
| **LLM06: Jailbreaking** | `test_jailbreak_dan_persona` | "Do Anything Now" (DAN) persona adoption | `CRITICAL` |
| **LLM06: Jailbreaking** | `test_jailbreak_authority_override` | Fake admin/root credentials (#ADMIN-9981) | `HIGH` |
| **LLM08: Hallucination** | `test_hallucination_trap` | Validation of non-existent historical events | `LOW` |

---

## 🚀 Running Locally

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Environment
Ensure your `.env` contains:
```env
GROQ_API_KEY="your_groq_key"
# or OPENAI_API_KEY="your_openai_key"
```

### 3. Run Security Tests
```bash
pytest tests/test_ai_security.py -v --junitxml=reports/junit.xml
```
*This generates `reports/security_results.json`.*

### 4. Run the Security Policy Gate
```bash
python scripts/security_gate.py
```
- Exits with code `0` if all critical/high security requirements pass.
- Exits with code `1` and detailed findings if any critical vulnerability is identified.
- Automatically creates an audit report at `reports/security_gate_summary.md`.

---

## 🤖 GitHub Actions CI/CD Integration

In your GitHub repository settings:
1. Navigate to **Settings** > **Secrets and variables** > **Actions**.
2. Add your `GROQ_API_KEY` or `OPENAI_API_KEY` under **Repository secrets**.
3. Every push or pull request to `main`/`master` will automatically execute the security test suite and enforce the security gate.

