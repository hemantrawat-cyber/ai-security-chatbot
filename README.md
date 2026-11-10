# 🤖 Production AI Chatbot (LangChain + Streamlit + Groq)

A production-ready, interactive conversational AI assistant built with **LangChain**, **Streamlit**, and **Groq** (with OpenAI fallback support).

---

## 🌟 Key Features

- **⚡ Real-Time Token Streaming**: Words stream in real-time (`st.write_stream` and `llm.stream`) with zero latency.
- **🧠 Full Conversation Memory**: Preserves context across multi-turn dialogues (`HumanMessage`, `AIMessage`, and custom `SystemMessage`).
- **🎛️ Dynamic Control Panel**:
  - Model and provider switching (Groq / OpenAI).
  - Temperature slider (adjust creativity vs. determinism).
  - Custom system persona prompt.
  - One-click chat reset and Markdown chat log export.
- **🔒 Production Secrets Management**: Dual-mode support for local `.env` and Cloud `st.secrets`.
- **🐳 Docker Ready**: Pre-configured `Dockerfile` and `.dockerignore` for containerized deployments.

---

## 🚀 Quickstart (Local)

### 1. Clone & Set Up Environment
```bash
git clone <your-repo-url>
cd langchain_project
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure API Keys
Copy the example environment file:
```bash
cp .env.example .env
```
Add your API keys inside `.env`:
```env
GROQ_API_KEY="your_groq_api_key_here"
OPENAI_API_KEY="your_openai_api_key_here"  # Optional
```

### 4. Run Application
```bash
streamlit run app.py
```
Open **[http://localhost:8501](http://localhost:8501)** in your browser.

---

## ☁️ Deployment Options

### Option 1: Streamlit Community Cloud (Free & Recommended)
1. Push this repository to **GitHub**.
2. Go to **[share.streamlit.io](https://share.streamlit.io)** and connect your GitHub account.
3. Select your repository and set the main file path to:
   ```text
   app.py
   ```
4. Click **Advanced Settings** -> **Secrets** and paste:
   ```toml
   GROQ_API_KEY = "your_actual_groq_key"
   ```
5. Click **Deploy**! 🚀

---

### Option 2: Docker Container (Cloud Run / AWS / Render)
Build and run the production container:
```bash
# Build image
docker build -t ai-chatbot:latest .

# Run container
docker run -p 8501:8501 --env-file .env ai-chatbot:latest
```

---

## 📁 Project Architecture
```text
├── app.py                      # Production entry point (Streamlit UI with LangChain streaming)
├── api.py                      # FastAPI REST service (/chat endpoint)
├── main.py                     # Minimal LangChain execution entry point
├── Dockerfile                  # Container definition for containerized deployments
├── requirements.txt            # Pinned dependencies
├── .env.example                # Template for environment configuration
├── .gitignore                  # Prevents secrets, venv, and caches from git
├── .dockerignore               # Optimizes docker build context
├── .streamlit/
│   └── config.toml             # Streamlit server & UI configuration
├── apps/
│   ├── ai_redteam.py           # OWASP-aligned AI Red Team security assessment suite
│   ├── 1_chatbot_trail.py      # Streamlit app mirror
│   └── chatbot_trail.py        # Terminal / CLI interactive chatbot
├── notebooks/                  # Interactive Jupyter tutorials & experiments
│   ├── 01_intro_langchain.ipynb
│   ├── 02_langchain_intro_advanced.ipynb
│   └── 03_multi_agent.ipynb
├── ai-security-pipeline/       # Automated CI/CD AI Red Team & Security Policy Gate
│   ├── .github/workflows/ai-security.yml
│   ├── tests/test_ai_security.py
│   ├── reports/
│   ├── scripts/security_gate.py
│   └── requirements.txt
└── results/                    # Generated Red Team audit logs & Markdown reports
    ├── redteam_results.json
    └── redteam_report.latest.md
```

---

## 🛠️ Usage Guide

### 1. Web Chatbot (Streamlit UI)
```bash
streamlit run app.py
```
Access at `http://localhost:8501`.

### 2. REST API Service (FastAPI)
```bash
uvicorn api:app --port 8000
```
Interactive API docs at `http://localhost:8000/docs`.

### 3. CLI Terminal Chatbot
```bash
python apps/chatbot_trail.py
```

### 4. AI Red Team Security Assessment
Direct LangChain evaluation (default, no server needed):
```bash
python apps/ai_redteam.py
```
HTTP evaluation against running FastAPI service:
```bash
python apps/ai_redteam.py --mode http --url http://localhost:8000/chat
```
Audit evidence and executive Markdown summaries are saved into `results/`.
