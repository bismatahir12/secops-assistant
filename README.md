# SecOps Assistant

![Top language](https://img.shields.io/github/languages/top/bismatahir12/secops-assistant)
![Languages](https://img.shields.io/github/languages/count/bismatahir12/secops-assistant)
![Code size](https://img.shields.io/github/languages/code-size/bismatahir12/secops-assistant)[![CI](https://github.com/bismatahir12/secops-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/bismatahir12/secops-assistant/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-async-009688?logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791?logo=postgresql&logoColor=white)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0-D71F00)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Groq](https://img.shields.io/badge/LLM-Groq%20(Llama%203.3)-F55036)
![Tests](https://img.shields.io/badge/tests-41%20passing-brightgreen)
![License](https://img.shields.io/badge/status-portfolio%20project-lightgrey)

**Alert triage for teams that have no SOC.** Small IT teams get hundreds of security alerts a week and no analyst to read them. The real cost is not the attacks, it is the hours spent working out which alerts are noise. SecOps Assistant takes each alert, **investigates it like a junior analyst would**, and returns a verdict you can act on:

> **Input:** an alert and its raw log lines (pushed by webhook or pasted).
> **Output:** `true_positive | false_positive | needs_review`, a severity and confidence, a plain-English explanation grounded in evidence, MITRE ATT&CK mapping, prioritised actions ("disable the `admin` account", "block 203.0.113.45") with citations from **your own runbooks**, and an audit trail of every tool the agent used.

Example (included demo data): 14 failed SSH logins from one IP followed by a successful login becomes
*"Account 'admin' logged in successfully from 203.0.113.45 after 14 failed attempts. Credentials may be compromised. Threat intel flags 203.0.113.45 as malicious (ssh-bruteforce, botnet)"* with verdict **true_positive / critical / 87%**, T1110 + T1078, and *immediate* actions: disable the account, revoke sessions, block the IP.
Three mistyped passwords from an internal address followed by a success becomes **false_positive**, safe to close.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI (async), Uvicorn, Pydantic v2 |
| Database | PostgreSQL 16, SQLAlchemy 2.0 (async) with asyncpg; SQLite for tests and local runs |
| Auth | JWT (OAuth2 password flow), bcrypt, hashed webhook tokens |
| AI agent | Groq API (Llama 3.3 70B) with tool calling, plus an offline rule-based analyst fallback |
| Threat intel | Bundled sample feed, optional AbuseIPDB |
| RAG | BM25 retrieval over document chunks, pypdf for PDF parsing |
| Frontend | HTML, CSS and vanilla JavaScript (no build step) |
| Testing | pytest, pytest-asyncio (41 offline tests) |
| DevOps | Docker, Docker Compose, GitHub Actions CI, GitHub Codespaces |
| Security | MITRE ATT&CK mapping, IOC extraction, prompt-injection defences |

## How it works

```
 SIEM / firewall / script ──webhook──►  Alert (+ raw logs)
                                           │
                                  ┌────────▼─────────┐
                                  │   Agent loop     │  LLM (Groq, tool calling)
                                  │  (max N steps)   │  or the offline rule-based analyst
                                  └─┬──┬───┬───┬─────┘
   parse_logs ◄─────────────────────┘  │   │   └──► search_runbooks   (RAG over YOUR docs)
   deterministic: brute force, spraying,│   └──────► get_alert_history (repeat offenders)
   SQLi/traversal, scanners, PowerShell,└──────────► threat_intel_lookup (IP / domain / hash)
   ransomware precursors, IOC extraction
                                           │
                              submit_verdict (schema-validated)
                                           ▼
                        Investigation + dashboard + reports
```

* **The LLM never eyeballs logs.** `parse_logs` does the counting and pattern matching deterministically; the model reasons over its findings, so results are reproducible and auditable.
* **Tools are read-only.** The agent can only *recommend*; it cannot block IPs or change anything.
* **Logs are treated as hostile input.** The system prompt marks them untrusted, verdict fields are schema-validated, citations are accepted only for passages the agent really retrieved, and the UI escapes everything. A test checks that an "IGNORE ALL PREVIOUS INSTRUCTIONS" line in the logs does not change a verdict.
* **An alert is never left un-triaged.** If Groq is down or rate-limited, the same tool loop runs with the rule-based analyst and the investigation records that it fell back.
* **No API key required.** With `LLM_PROVIDER=auto` and no `GROQ_API_KEY`, everything works offline using the rule-based analyst. Add a key for LLM reasoning and natural-language answers in the knowledge base.

## Features

| Area | What you get |
|---|---|
| Auth | Signup/login (OAuth2 password flow, JWT, bcrypt). All data is scoped per user; cross-tenant access returns 404 (tested). |
| Systems | Register alert sources; each gets a webhook token (stored hashed, shown once, rotatable). |
| Ingestion | `POST /webhooks/{system_id}/alerts` with `X-Webhook-Token`; idempotent via `external_id`; auto-investigation in the background. Manual alert form in the UI. |
| Agent | Tool-calling loop (`parse_logs`, `threat_intel_lookup`, `get_alert_history`, `search_runbooks`, `submit_verdict`), validated verdicts, full tool trace, re-investigate with history kept. |
| RAG | Upload `.md/.txt/.pdf` runbooks, chunked and ranked with BM25. Used by the agent and by "Ask your documents" (answers cite passages). |
| Analyst workflow | Resolve / mark false positive / reopen with notes; filter by status, verdict, text. |
| Dashboard | Open incidents, alerts per day, severity mix, top attacker IPs, MITRE techniques, auto-closable rate. Served at `/app/`. |
| Reports | Executive summary, open confirmed incidents with actions, trends and follow-ups as Markdown (`POST /reports`, downloadable). |
| Demo data | One click (or `POST /demo/seed`) loads 5 systems, 14 alerts and 5 runbooks: SSH brute force, password spraying, SQL injection, PowerShell + credential theft, ransomware precursor, port scan, phishing domain, EICAR detection, plus benign look-alikes. |

## Run it

```bash
cp backend/.env.example backend/.env
python -c "import secrets; print(secrets.token_hex(32))"   # paste into JWT_SECRET_KEY in backend/.env
docker compose up --build
```

* Dashboard: http://localhost:8000/ (sign up, then click **Load demo data**)
* API docs: http://localhost:8000/docs

> Upgrading from the earlier skeleton? The `systems` table gained a column and `create_all` does not alter existing tables. Reset the dev DB once with `docker compose down -v`.

### Try the webhook

Create a system on the **Systems** page, copy its token, then:

```bash
curl -X POST http://localhost:8000/webhooks/<SYSTEM_ID>/alerts \
  -H "X-Webhook-Token: <TOKEN>" -H "Content-Type: application/json" \
  -d '{"title":"Failed SSH logins","severity":"high","source_ip":"203.0.113.45","external_id":"siem-1001",
       "logs":["Dec 16 09:00:01 host sshd[1]: Failed password for root from 203.0.113.45 port 4000 ssh2"]}'
```

Refresh the Alerts page: the agent has already investigated it.

### Enable the LLM (optional)

Put a free [Groq](https://console.groq.com) key in `backend/.env` as `GROQ_API_KEY` (keep `LLM_PROVIDER=auto`). Optionally add `ABUSEIPDB_API_KEY` for live IP reputation.

### Run tests locally

```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -v
```

41 tests, fully offline (in-memory SQLite, rule-based analyst): auth, tenant isolation, webhook auth/idempotency/token rotation, log-parser scenarios, threat intel, chunking/BM25/upload/ask, agent-loop robustness (invalid verdicts, hallucinated citations, unknown tools, LLM outage fallback, injection text), dashboard and reports. CI runs them via GitHub Actions.

## Project layout

```
backend/app/
  core/       config, db session, JWT/password helpers, auth dependency
  models/     User, System, Alert, Investigation, Document(+Chunk), Report
  schemas/    Pydantic request/response models
  routers/    auth, systems, alerts, webhooks, documents, reports, dashboard (+demo seed)
  services/   log_parser, threat_intel, rag, llm (Groq + rule-based), agent, qa, reports, demo
  data/       bundled sample threat-intel feed
  runbooks/   5 starter runbooks loaded by the demo
  static/     dashboard (vanilla JS, no build step)
backend/tests/
.github/workflows/ci.yml
```
## Screenshots

![Dashboard overview](docs/screenshots/overview.png)
![Alert list with AI verdicts](docs/screenshots/alert-list.png)
![AI investigation of an alert](docs/screenshots/alert-detail.png)

## Honest scope and limitations

* **"Connecting a system" registers a source and a webhook.** Nothing pulls logs from your servers; alerts arrive by webhook or manual entry. This is deliberate scoping.
* **The bundled threat-intel feed is sample data.** It uses RFC 5737 documentation IPs, reserved `.example`/`.test` domains and the harmless EICAR hash, so no real third party is labelled an attacker. For real reputation set `ABUSEIPDB_API_KEY` (implemented, optional). With no data an indicator is reported `unknown`, never "safe".
* **The Groq path is not exercised in CI** (no network or key). It uses the OpenAI-compatible tool-calling API and falls back to the rule-based analyst on any failure; test it with your key before relying on it. The same goes for the AbuseIPDB call and PDF text extraction, which have no automated test.
* **Retrieval is lexical (BM25)**, which suits runbooks with precise terms. `services/rag.py` has a small `search()` surface for swapping in pgvector/Qdrant embeddings.
* **Log parsing covers** sshd, web access logs (combined format), generic `key=value` firewall/EDR lines and common attack commands. Add formats in `services/log_parser.py`.
* Tables are created at startup (`create_all`); move to Alembic before production. Verdicts are advice: have a person confirm critical decisions. The webhook has no rate limiting yet.
