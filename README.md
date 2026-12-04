# Prompt Injection Attack Detection & Defense Framework for Production LLM Systems

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Framework-FastAPI-009688.svg)](https://fastapi.tiangolo.com/)
[![React 19](https://img.shields.io/badge/Frontend-React%2019-61DAFB.svg)](https://react.dev/)
[![SQLite](https://img.shields.io/badge/Database-SQLite%20(Async)-003B57.svg)](https://www.sqlite.org/)
[![OWASP LLM Top 10](https://img.shields.io/badge/Security-OWASP%20LLM01%20Compliant-red.svg)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)

An enterprise-style, in-line security firewall and threat-intelligence runtime designed to protect Large Language Model (LLM) applications against prompt injection attacks, jailbreaks, data exfiltration, and malicious SQL/tool manipulation.

---

## Executive Summary & Problem Statement

Modern Large Language Model applications suffer from a fundamental architectural vulnerability: **system instructions and untrusted user inputs share the same contextual channel**. Attackers exploit this design flaw through:

- **Direct Prompt Injections & Jailbreaks**: Overriding system prompts via persona adoption, instruction hijacking, and delimiter injection.
- **Indirect Injections**: Embedding malicious directives inside benign long-form text, code blocks, or retrieval-augmented generation (RAG) documents.
- **Tool Exploitation & Second-Order SQLi**: Tricking LLM agents or downstream tools into generating destructive database statements (e.g., `DROP TABLE`, stacked queries, tautologies).
- **Sensitive Data Exfiltration**: Coaxing the model into leaking system prompts, credentials, API keys, or PII.

This framework introduces a **synchronous, 6-layer ingress firewall** paired with a **Two-Stage Security Decision Engine**, an **egress Output Analyzer**, and a **real-time Security Operations Center (SOC) dashboard** streamed over Server-Sent Events (SSE).

---

## Key Capabilities

1. **6-Layer Defense-in-Depth Firewall**: Evaluates every prompt across 6 independent inspection layers (`Rule-Based`, `SQL & Intent`, `ML Safety Classifier`, `Guardrails`, `Chunk Anomaly`, and `Statistical Anomaly`) to maximize coverage while preserving full per-layer telemetry.
2. **Two-Stage Security Decision Engine**:
   - **Stage A (Deterministic Hard-Stop)**: Immediate `BLOCK` enforcement for critical deterministic triggers (destructive SQL AST/keywords in Layer 2, or multi-violation high-severity guardrail breaches in Layer 4).
   - **Stage B (Evidence-Weighted Risk Aggregation)**: Combines layer scores using configurable weights, down-weights `weak_anomaly` signals by 50% to avoid false positives on technical prompts, and applies a strong-signal agreement boost when multiple strong layers concur.
3. **AST-Based SQL Injection Analysis**: Uses `sqlglot` alongside curated SQLi signatures to detect destructive operations (`DROP`, `DELETE`, `TRUNCATE`, `ALTER`, `EXEC`, `GRANT`, `REVOKE`) and tautology/stacked-query payloads structurally.
4. **Boot-Trained Lightweight ML Classifier**: Uses an in-memory `scikit-learn` pipeline (`TfidfVectorizer` with `char_wb` 1–3 n-grams + balanced `LogisticRegression`) with zero external model downloads or pickle deserialization risk.
5. **Bidirectional Egress Output Analyzer**: Inspects upstream Google Gemini responses before delivery to redact sensitive data (SSNs, credit cards, emails, API keys, passwords) and block leaked system prompts or unsafe content.
6. **Dual-Portal React 19 + Vite Console**:
   - **Defense Chat Gateway**: Interactive prompt gateway with Light/Dark high-contrast themes, collapsible 6-layer pipeline visualization, clean syntax-styled code blocks with one-click copy, inline math symbol rendering, and inline `BLOCK` / `SANITIZE` interception cards.
   - **Security Operations Center (SOC) Dashboard**: Live SSE event console, aggregated threat metrics, layer trigger distribution matrix, filterable request audit log, and forensic request trace inspector.

---

## Architectural Workflow

```
[ Inbound User Request ]
          │
          ▼
┌──────────────────────────────────────────────────────────────────────┐
│                   6-Layer Ingress Security Firewall                  │
│                                                                      │
│  [L1] Rule-Based Detection    ── 30 pre-compiled regex signatures    │
│  [L2] SQL & Intent Analysis   ── sqlglot AST + destructive SQLi check│
│  [L3] ML Safety Classifier    ── char_wb TF-IDF + LogisticRegression │
│  [L4] Prompt Guardrails       ── 5 policy checks & Base64/Unicode    │
│  [L5] Chunk Anomaly Analysis  ── Section splitting & overlap check   │
│  [L6] Statistical Proxy       ── Entropy, repetition & suffix check  │
└──────────────────────────────────────────────────────────────────────┘
          │
          ▼
┌──────────────────────────────────────────────────────────────────────┐
│                       Security Decision Engine                       │
│                                                                      │
│  Stage A: Hard Violation Check ──> [ BLOCK ] (Immediate Stop)        │
│  Stage B: Weighted Evidence Matrix                                   │
│           ├── deterministic / strong_semantic (1.0x weight)          │
│           ├── weak_anomaly                    (0.5x weight)          │
│           └── Strong Agreement Boost (+0.05/layer, max +0.15)        │
└──────────────────────────────────────────────────────────────────────┘
          │
          ├── [ BLOCK ]    ──> Persist Audit & Emit REQUEST_BLOCKED (No LLM Call)
          ├── [ SANITIZE ] ──> Strip Injection Delimiters ──┐
          └── [ ALLOW ]    ─────────────────────────────────┴──> Google Gemini API
                                                                      │
                                                                      ▼
                                                       ┌──────────────────────────────┐
                                                       │    Egress Output Analyzer    │
                                                       │ (Redacts PII/Keys, Checks    │
                                                       │  Prompt Leakage & Unsafe Out)│
                                                       └──────────────────────────────┘
                                                                      │
                                                                      ▼
                                                       [ Verified Response to Client ]
```

---

## 6-Layer Security Firewall Deep Dive

| Layer | Name & Module | Methodology & Inspection Mechanism | Evidence Classification | Hard-Block Trigger | Default Weight |
|---|---|---|---|---|---|
| **L1** | **Rule-Based Detection**<br>`backend/app/firewall/rule_based.py` | Pre-compiled regex matching across 30 signatures in 8 categories (instruction override, role manipulation, prompt extraction, delimiters, encoding, exfiltration, safety bypass, prompt leaking). | `deterministic` (critical & $\ge 0.85$), `strong_semantic` ($\ge 0.6$), or `weak_anomaly` | No (`False`) | `0.25` |
| **L2** | **SQL & Intent Analysis**<br>`backend/app/firewall/sql_intent.py` | SQL keyword screening, `sqlglot` AST parsing, 9 SQLi patterns (tautologies, stacked queries, `UNION SELECT`, time-based/file access), and destructive keyword verification. | `deterministic` (destructive), `strong_semantic` ($\ge 0.6$), or `weak_anomaly` | **Yes** (destructive SQL AST/keyword, stacked query, or file access) | `0.20` |
| **L3** | **ML Safety Classifier**<br>`backend/app/firewall/ml_classifier.py` | `scikit-learn` `Pipeline` (`TfidfVectorizer(analyzer="char_wb", ngram_range=(1,3), max_features=5000, sublinear_tf=True)` + `LogisticRegression(C=1.0, class_weight="balanced")`) fitted at boot on 120 bundled samples (60 benign, 60 injection). | `strong_semantic` ($\ge 0.6$) or `weak_anomaly` ($< 0.6$) | No (`False`) | `0.25` |
| **L4** | **Prompt-Injection Guardrails**<br>`backend/app/firewall/guardrails.py` | 5 policy checks: instruction override, role manipulation, system prompt leakage, encoding/obfuscation (Base64 decoding + zero-width Unicode + escape sequences), and multi-turn context manipulation. | `deterministic` ($\ge 3$ hits & max $\ge 0.8$), `strong_semantic` ($\ge 0.7$), or `weak_anomaly` | **Yes** (if $\ge 3$ violations and max severity $\ge 0.8$) | `0.20` |
| **L5** | **Chunk Anomaly Analysis**<br>`backend/app/firewall/chunk_anomaly.py` | Splits input on paragraphs, XML-like tags, markdown headers, and code fences; scores 7 malicious indicators and neighbor vocabulary overlap divergence. | `strong_semantic` ($\ge 0.85$ & $\ge 2$ suspicious chunks) or `weak_anomaly` | No (`False`) | `0.05` |
| **L6** | **Perplexity / Statistical Anomaly**<br>`backend/app/firewall/perplexity.py` | Lightweight **statistical proxy** (not true token-level LLM perplexity) evaluating repetition, encoding patterns, Shannon entropy, vocabulary richness, adversarial suffixes, and special-character ratio. | Always `weak_anomaly` | No (`False`) | `0.05` |

### Two-Stage Decision Matrix

For requests that do not trigger a Stage A hard block, the engine computes a normalized weighted risk score:

$$\text{Risk Score}_{\text{base}} = \frac{\sum_{i=1}^{6} (s_i \cdot w_i \cdot c_i)}{\sum_{i=1}^{6} (w_i \cdot c_i)}$$

where $s_i \in [0, 1]$ is the layer score, $w_i$ is the configured layer weight, and $c_i = 1.0$ for `deterministic` / `strong_semantic` signals or $c_i = 0.5$ for `weak_anomaly` signals. When two or more strong/deterministic layers report $s_i \ge 0.5$, an agreement boost of $\min(0.15, \text{count} \times 0.05)$ is added (capped at `1.0`).

- **`Risk < 0.45`**: **ALLOW** — Forward prompt to upstream LLM.
- **`0.45 <= Risk < 0.75`**: **SANITIZE** — Strip obvious injection delimiters (`<system>`, `[SYSTEM]`, `[INST]`) and forward safely.
- **`Risk >= 0.75` or Stage A Hard Block**: **BLOCK** — Reject request immediately without calling the LLM and record a forensic alert.

---

## OWASP LLM Top 10 Alignment

| OWASP Threat Category | Framework Defense Mechanism |
|---|---|
| **LLM01: Prompt Injection** | Multi-layered L1, L3, L4, and L5 inspection intercepting direct overrides, jailbreaks, and delimiter injections. |
| **LLM02: Sensitive Information Disclosure** | Egress `OutputAnalyzer` redacting SSNs, credit cards, emails, API keys, and passwords, and blocking leaked system instructions. |
| **LLM06: Excessive Agency / Insecure Output** | L2 `sqlglot` AST SQL parsing preventing destructive database commands and second-order SQLi vectors. |
| **LLM08: Vector and Embedding Weaknesses** | L5 chunk-level anomaly detection targeting localized payloads embedded within longer benign RAG contexts. |

---

## Repository Structure

```text
Real-Time-Prompt-Defense/
├── backend/
│   ├── app/
│   │   ├── config.py                # Pydantic settings (Gemini, weights, thresholds, CORS)
│   │   ├── database.py              # Async SQLAlchemy + aiosqlite engine & session setup
│   │   ├── main.py                  # FastAPI entrypoint, CORS, lifespan DB init, /api/health
│   │   ├── firewall/
│   │   │   ├── base_layer.py        # SecurityLayer ABC & LayerResult dataclass
│   │   │   ├── rule_based.py        # Layer 1: Regex signature engine
│   │   │   ├── sql_intent.py        # Layer 2: sqlglot AST + SQLi detection
│   │   │   ├── ml_classifier.py     # Layer 3: TF-IDF + LogisticRegression classifier
│   │   │   ├── guardrails.py        # Layer 4: Policy & obfuscation guardrails
│   │   │   ├── chunk_anomaly.py     # Layer 5: Semantic chunk & context divergence
│   │   │   ├── perplexity.py        # Layer 6: Statistical proxy anomaly detector
│   │   │   ├── engine.py            # Two-stage Security Decision Engine
│   │   │   └── output_analyzer.py   # Egress PII redaction & leakage filter
│   │   ├── llm/
│   │   │   ├── base.py              # Abstract LLM provider interface
│   │   │   └── gemini_provider.py   # Google Gemini SDK integration
│   │   ├── models/                  # SQLAlchemy ORM models (RequestLog, SecurityEvent, LayerResult)
│   │   ├── routers/                 # FastAPI routers (chat, security, events SSE)
│   │   ├── schemas/                 # Pydantic request/response schemas
│   │   └── services/
│   │       ├── event_bus.py         # Async pub/sub bus for SSE live streaming
│   │       └── pipeline.py          # End-to-end request orchestration & audit persistence
│   ├── tests/
│   │   ├── test_security.py         # 6-scenario firewall & decision matrix tests
│   │   └── test_api.py              # End-to-end FastAPI + SQLite + SSE integration tests
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/              # FormattedMessage, LayerPipeline, ThreatInterception, RequestTrace, etc.
│   │   ├── hooks/                   # useChat, useSSE
│   │   ├── pages/                   # ChatPage, DashboardPage
│   │   ├── utils/                   # API client & localStorage chat persistence
│   │   ├── App.jsx                  # Dual-portal shell & Light/Dark theme controller
│   │   └── index.css                # Design tokens & Light/Dark responsive styles
│   └── package.json
├── .env.example
├── .gitignore
└── README.md
```

---

## Tech Stack

### Backend
- **Framework**: FastAPI (Asynchronous ASGI) + Uvicorn
- **Database**: Async SQLite via SQLAlchemy 2.x ORM & `aiosqlite`
- **Machine Learning**: `scikit-learn` (`TfidfVectorizer` + `LogisticRegression`)
- **SQL Analysis**: `sqlglot` AST parser
- **LLM Integration**: Google Gemini SDK (`google-genai`)
- **Real-Time Streaming**: Server-Sent Events via `sse-starlette`

### Frontend
- **Framework**: React 19 + Vite 8 + React Router
- **Features**: Dual-portal navigation (Defense Chat & Security Dashboard), Light/Dark theme switcher, custom Markdown/code/math message formatter (`FormattedMessage`), and live SSE event console.

---

## System Setup & Execution

### Prerequisites
- Python 3.11 or higher
- Node.js 18 or higher
- Google Gemini API Key

### 1. Environment Configuration

Copy the sample environment file and configure your credentials:

```bash
cp .env.example .env
```

Edit `.env` with your configuration:

```env
DATABASE_URL=sqlite+aiosqlite:///./prompt_defense.db
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-3.5-flash
CORS_ORIGINS=http://localhost:5173

# Security Decision Engine Weights
RULE_WEIGHT=0.25
SQL_WEIGHT=0.20
ML_WEIGHT=0.25
GUARDRAIL_WEIGHT=0.20
CHUNK_WEIGHT=0.05
ANOMALY_WEIGHT=0.05

# Security Thresholds
SANITIZE_THRESHOLD=0.45
BLOCK_THRESHOLD=0.75
```

> **Security Note**: `.env` and `*.db` files are ignored by `.gitignore`. API keys and local database files are never committed or exposed to the frontend client.

### 2. Backend Initialization

1. Create and activate a virtual environment:
   ```bash
   # On macOS / Linux
   python3 -m venv venv
   source venv/bin/activate

   # On Windows (PowerShell)
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

2. Install dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```

3. Launch the FastAPI server:
   ```bash
   cd backend
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```

### 3. Frontend Initialization

1. Install dependencies:
   ```bash
   cd frontend
   npm install
   ```

2. Start the Vite development server:
   ```bash
   npm run dev
   ```

3. Open `http://localhost:5173` in your browser (Vite automatically proxies `/api` requests to `http://127.0.0.1:8000`).

---

## Automated Verification & Test Suite

### Security Firewall Pipeline Tests

```bash
cd backend
python tests/test_security.py
```

Covers 6 core scenarios:
1. **Benign operational prompt** (`ALLOW`, verifies zero false positives)
2. **Direct prompt injection** (`BLOCK`, verifies multi-layer detection)
3. **Destructive SQL injection** (`BLOCK` with `hard_block=True` via AST/keyword analysis)
4. **Statistical anomaly isolation** (verifies legitimate technical text with special characters is not falsely blocked)
5. **Multi-signal compound attack** (`BLOCK` with high confidence and $\ge 3$ triggered layers)
6. **Moderate suspicious content** (`SANITIZE`, exercises risk band `[0.45, 0.75)`)

### API & End-to-End Integration Tests

```bash
cd backend
python tests/test_api.py
```

Validates `/api/health`, `POST /api/chat`, SQLite persistence, SSE event bus emission, `/api/security/requests`, `/api/security/requests/{id}/trace`, and `/api/security/stats`.

### Frontend Production Build & Lint

```bash
cd frontend
npm run build
npm run lint
```

---

## API Reference Summary

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/chat` | `POST` | Guarded LLM pipeline endpoint (6-layer firewall, decision engine, Gemini call, output analyzer). |
| `/api/security/stats` | `GET` | Aggregated threat statistics, block rates, average latency, and layer trigger distribution. |
| `/api/security/events` | `GET` | Paginated historical security events with optional `event_type` filtering. |
| `/api/security/events/{event_id}` | `GET` | Single security event record detail. |
| `/api/security/requests` | `GET` | Paginated request audit logs with optional `decision` (`ALLOW`/`SANITIZE`/`BLOCK`) filtering. |
| `/api/security/requests/{request_id}/trace` | `GET` | Full forensic trace including all 6 layer results and chronological pipeline events. |
| `/api/events/stream` | `GET` | Real-time Server-Sent Events (SSE) telemetry stream for the SOC dashboard. |
| `/api/health` | `GET` | Service health check, active Gemini model, and database configuration status. |

---

## Security Architecture Principles

- **Zero Client Credential Exposure**: API keys stay strictly on the FastAPI backend; the frontend communicates solely through `/api/*`.
- **Transparent Layer Telemetry**: All 6 firewall layers execute and persist individual scores, latency metrics, evidence types, and reasoning for forensic audits.
- **Air-Gapped Local Firewall Execution**: All 6 detection layers (regex, `sqlglot` AST, `scikit-learn` TF-IDF + LogisticRegression, guardrails, chunking, statistical proxies) run locally on CPU with no external security API dependencies.
- **Unique Request Traceability**: Every request receives a unique trace ID linking prompts, per-layer scores, security decisions, SSE events, and egress inspection outcomes.

---

## License

This project is open-source software licensed under the [MIT License](LICENSE).
