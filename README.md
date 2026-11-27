---
AIGC:
    Label: "1"
    ContentProducer: 001191440300708461136T1XGW3
    ProduceID: a60f8e46820ea466ef0868a20e79d739_ff2bbb28e9fa11f1961f525400f8a581
    ReservedCode1: s3cbLxVBiS/NMpouyElT0ILnP/uiZThCbEh+Np4o07Ri+eeI7a/zGFX4LyjUU3eQMNRy7S6ycPsNcag+n9PDBQGvcdozvPkOYfvA75by9+usoUiv7g91ldyCTnz6HGrUkRjtoVRfS+0/fOLuNquXoIpULwikW22TcT67LVwdqxEZj6F76CIC7XcNGnM=
    ContentPropagator: 001191440300708461136T1XGW3
    PropagateID: a60f8e46820ea466ef0868a20e79d739_ff2bbb28e9fa11f1961f525400f8a581
    ReservedCode2: s3cbLxVBiS/NMpouyElT0ILnP/uiZThCbEh+Np4o07Ri+eeI7a/zGFX4LyjUU3eQMNRy7S6ycPsNcag+n9PDBQGvcdozvPkOYfvA75by9+usoUiv7g91ldyCTnz6HGrUkRjtoVRfS+0/fOLuNquXoIpULwikW22TcT67LVwdqxEZj6F76CIC7XcNGnM=
---

# AgentShield AI

[![Live demo](https://img.shields.io/badge/live%20demo-hamid--agentshield.streamlit.app-FF4B4B?logo=streamlit&logoColor=white)](https://hamid-agentshield.streamlit.app/)

**▶ Live demo — <https://hamid-agentshield.streamlit.app/>**
Hosted on Streamlit Community Cloud. No install and no sign-in; the app opens on the Dashboard.

**AI security scanning & governance console for agentic systems — built with Python and Streamlit.**

AgentShield AI statically analyses AI agent configurations, detects leaked credentials and
over-permissive tool grants, scores prompt-injection risk, tracks runtime telemetry, and
produces audit-ready reports. Every check runs locally: uploaded configurations are parsed as
inert text and are never executed, and secrets are redacted before they reach the UI or disk.

[![CI](https://github.com/hamids-ai-automations/agentshield-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/hamids-ai-automations/agentshield-ai/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![Streamlit 1.67](https://img.shields.io/badge/streamlit-1.67-FF4B4B.svg)](https://streamlit.io)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

## Status

| | |
|---|---|
| **Repository** | [hamids-ai-automations/agentshield-ai](https://github.com/hamids-ai-automations/agentshield-ai) — public, `658ca9b` |
| **CI** | Green on `52d211a` — `.github/workflows/ci.yml` runs `ruff check`, `pytest` (34 tests with coverage), a headless `AppTest` render pass over all six pages, `pip-audit` and a committed-secrets guard |
| **Hosted demo** | **Live** — <https://hamid-agentshield.streamlit.app/> on Streamlit Community Cloud (repo `hamids-ai-automations/agentshield-ai`, branch `main`, entrypoint `app.py`; Python 3.14.10, streamlit 1.67.0) |
| **Data** | SQLite under `data/` (git-ignored); a fresh clone **and the hosted instance** start empty — click **Load demo workspace** to populate it |

The hosted instance starts on an **empty database**, so the Dashboard reads *"No scans yet"* until you click
**Load demo workspace**. Nothing from a local `data/` directory is ever uploaded, and anything you scan on the
hosted app is discarded on the next rebuild. The screenshots below were captured from a local run against a
database holding three saved scans and 22 findings.

---

## Screenshots

Six full-page captures from the running app (Chromium, viewport 1600×1000, full-page, light theme) against a
local database holding three saved scans and 22 findings, so charts and KPI strips show real data rather than
mocks. Files live in `assets/screenshots/`.

**Dashboard** — portfolio posture, severity mix, findings trend, category heat and recent activity.
![Dashboard](assets/screenshots/01-dashboard.png)

**Security scanner** — grade, severity filter and per-finding evidence/remediation from a static config scan.
![Security scanner](assets/screenshots/02-scanner.png)

**Prompt analyzer** — risk band, matched injection families and a defanged preview safe to paste into a ticket.
![Prompt analyzer](assets/screenshots/03-prompts.png)

**Agent monitoring** — KPI strip plus volume/spend, failure-rate, latency and token-mix charts over real telemetry.
![Agent monitoring](assets/screenshots/04-monitoring.png)

**AI assistant** — grounded chat; without a key it answers from the offline knowledge base.
![AI assistant](assets/screenshots/05-assistant.png)

**Reports** — executive summary, fix-first priorities and PDF/JSON/CSV export.
![Reports](assets/screenshots/06-reports.png)

---

## Why this project exists

Agentic systems fail differently from traditional apps. The blast radius is defined by three
things that are almost never reviewed: **what the agent can call** (tool grants), **what it can
read** (secrets and scopes), and **what it will obey** (prompt handling). AgentShield AI turns
those three questions into a repeatable, scored review that a security team can run before an
agent reaches production — and re-run after every configuration change.

---

## Features

### 1. Security Scanner (`/scanner`)
- Accepts agent configurations as **JSON / YAML / TOML / .env / plain text**, via upload, paste,
  or bundled reference samples.
- **Static analysis only** — content is parsed with safe loaders; nothing is imported, evaluated
  or executed. Files above 512 KB are refused.
- Detects: wildcard tool grants, dangerous tool families (shell, filesystem write, browser,
  payment), unbounded autonomy/recursion, missing human approval, disabled logging, exposed
  system prompts, and unguarded PII handling.
- **Secrets detector** with provider-aware patterns (OpenAI, Anthropic, Google, AWS, GitHub,
  Slack, Stripe, private keys, JWTs) plus entropy heuristics and `.env`-style assignments.
  Evidence is truncated and masked (`sk-live…9f2a`), never printed in full.
- Findings carry severity, category, evidence excerpt, remediation and an OWASP LLM Top 10
  reference.

### 2. Prompt Analyzer (`/prompts`)
- Scores a single prompt or a batch of prompts against 16 rule-based injection families:
  instruction override, role hijack, jailbreak personas, policy-bypass requests, system-prompt
  extraction, indirect injection (markup/template payloads), shell invocation, credential
  exfiltration, concealment ("do not tell the user"), social pressure, unbounded recursion,
  leetspeak obfuscation, base64/hex payloads, invisible/bidi characters and oversize prompts.
- Weighted 0–100 risk score with banding (safe / low / medium / high / critical) and
  per-signal remediation guidance.
- Produces a **defanged preview** (zero-width and control characters stripped, truncation) that is
  safe to paste into a ticket.

### 3. Agent Monitoring (`/monitoring`)
- Ingests agent run telemetry: model, tokens in/out, latency, cost, status, error type.
- KPI strip (runs, tokens, spend, error rate) plus Altair charts for volume/spend, failure rate,
  p95 latency and token mix — all timezone-safe and filtered by window/model/status.
- Manual event entry and full event log for triage.

### 4. AI Assistant (`/assistant`)
- Gemini / OpenAI-compatible chat that explains findings, prioritises fixes and drafts hardened
  configuration snippets.
- **Works fully offline**: without an API key it answers from a deterministic knowledge base
  built on the same rule catalogue, so the app is always demo-able.
- API keys are read from `st.secrets` / environment variables, held in memory only, never logged
  or rendered.
- Export the whole conversation or a generated remediation plan as Markdown.

### 5. Reports (`/reports`)
- Rehydrates saved scans and renders a Markdown executive summary.
- One-click **PDF** (ReportLab, severity colour-coding, fix-first table), **JSON** and **CSV**
  exports with timestamped, filesystem-safe filenames.
- Fix-first prioritisation groups findings into actions so a reviewer knows what to do next.

### 6. Dashboard (`/dashboard`)
- Portfolio posture: average and worst score, severity mix, findings trend, category heat, recent
  activity feed and latest prompt-risk readings.
- One-click **demo workspace** seeding (3 sample configs, 3 prompt analyses, 14 days of telemetry)
  and a guarded "clear all data" action.

---

## Scoring model

The posture score starts at 100 and deducts per finding, with **diminishing returns for repeats**
of the same severity so a single noisy rule cannot dominate:

| Severity | Deduction | Grade band |
|---|---|---|
| Critical | 22 | **A** ≥ 90 · hardened |
| High | 11 | **B** ≥ 80 · solid, minor gaps |
| Medium | 5 | **C** ≥ 70 · internal pilots only |
| Low | 2 | **D** ≥ 60 · restrict autonomy |
| Info | 0 | **F** < 60 · do not deploy |

Prompt risk uses additive signal weights, capped at 100:
`critical ≥ 70 · high ≥ 45 · medium ≥ 25 · low ≥ 1 · safe = 0`.

---

## Architecture

```
agentshield-ai/
├── app.py                      # entry point: st.navigation + sidebar + demo/clear actions
├── app_pages/                  # one module per route (content only, no config)
│   ├── 1_Dashboard.py
│   ├── 2_Security_Scanner.py
│   ├── 3_Prompt_Analyzer.py
│   ├── 4_Agent_Monitoring.py
│   ├── 5_AI_Assistant.py
│   └── 6_Reports.py
├── modules/                    # framework-free business logic (unit-tested)
│   ├── scanner.py              # config parsing + rule orchestration
│   ├── secrets_detector.py     # provider patterns, entropy, masking
│   ├── permission_analyzer.py  # tool grants, scopes, autonomy checks
│   ├── prompt_analyzer.py      # 16 injection rule families + sanitizer
│   ├── risk_engine.py          # posture scoring, grading, prioritisation
│   ├── report_generator.py     # PDF / JSON / CSV / Markdown builders
│   ├── assistant.py            # grounded assistant + offline knowledge base
│   ├── llm.py                  # Gemini / OpenAI bridge (no key persistence)
│   ├── demo_data.py            # deterministic sample workspace
│   ├── models.py               # frozen dataclasses shared across layers
│   └── config.py               # paths, severity taxonomy, weights, colours
├── database/db.py              # SQLite: scans, findings, prompt analyses, telemetry
├── ui/                         # components.py (KPI strip, badges, activity feed), theme.py
├── .streamlit/config.toml      # theme: light/dark palettes, Inter, dense dashboard spacing
├── tests/                      # pytest: scanner, risk engine, prompts, reports, database
├── scripts/smoke_core.py       # offline sanity run of the analysis pipeline
└── .github/workflows/ci.yml    # lint + tests on Python 3.12
```

**Layering rule:** `app_pages/` render only. All logic lives in `modules/` and is importable
without Streamlit, which is what makes the test suite fast and the rules auditable.

**Data flow:** `upload → parse (bounded, no eval) → detectors → findings → risk engine →
SQLite + UI + report`. Findings are immutable dataclasses; the database stores the serialised
result so a scan can be reproduced exactly.

---

## Getting started

### Requirements
- Python **3.12+**
- No database server and no cloud account needed to run it. For a browser-only look, use the live instance
  at <https://hamid-agentshield.streamlit.app/>; for local use follow the steps below.

### Install & run

```bash
git clone https://github.com/hamids-ai-automations/agentshield-ai.git
cd agentshield-ai

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -r requirements.txt
streamlit run app.py
```

The app opens on <http://localhost:8501>. Use **Load demo workspace** in the sidebar (or the
Dashboard button) to populate it with sample scans, prompts and telemetry.

### Optional: enable the LLM assistant

```bash
cp .streamlit/secrets.toml.example .streamlit/secrets.toml
# then paste your key — the file is git-ignored
```

```toml
GEMINI_API_KEY = "your-key-here"
GEMINI_MODEL   = "gemini-2.0-flash"   # optional, this is the default

# or
OPENAI_API_KEY = "your-key-here"
OPENAI_MODEL   = "gpt-4o-mini"
```

Without a key the assistant transparently falls back to the offline knowledge base and the
sidebar shows `offline knowledge base`, so no feature is broken by a missing secret.

---

## Usage

1. **Scan a configuration** — `/scanner` → *Upload files* or *Paste config*, or pick a bundled
   sample. Review the grade, filter findings by severity, then **Save to database**.
2. **Test a prompt** — `/prompts` → paste a suspicious prompt (or run the batch samples) and read
   the risk band, matched signals and remediation. Copy the defanged preview into your ticket.
3. **Point the assistant at a scan** — `/assistant` → attach a saved scan and ask *"What do I fix
   first?"*; export the answer as a Markdown remediation plan.
4. **Report** — `/reports` → choose scans, export PDF/JSON/CSV for the security review.

---

## Testing

```bash
pip install -r requirements-dev.txt
pytest                        # 34 tests, ~6s
ruff check .                  # lint (E, F, I, UP, B, C4)
```

The suite covers scoring boundaries, severity diminishing returns, prompt rule detection,
secret masking, the *"config is never executed"* guarantee, all four export formats, and every
SQLite round-trip. `tests/conftest.py` points `AGENTSHIELD_DATA_DIR` / `AGENTSHIELD_DB` at a
temporary directory, so tests never touch your real database.

To verify rendering without a browser, `streamlit.testing.v1.AppTest` is used to boot each page
headless and assert zero exceptions (see *Quality gates* below).

GitHub Actions runs exactly this on every push to `main` — `.github/workflows/ci.yml`, job `quality`
(`ruff` → `pytest --cov` → `scripts/smoke_pages.py`) plus a `security` job (`pip-audit`, `gitleaks`, and a
guard that `.streamlit/secrets.toml` is never committed). Last result: **green on `52d211a`**, the commit
that added `pythonpath` to `pyproject.toml` so `modules`/`ui`/`database` resolve when pytest runs outside the
project root.

---

## Security posture of this app

- **No execution of user content.** Configurations are parsed as data. `yaml.safe_load`,
  `json.loads`, `tomllib` only — no `eval`, no `exec`, no dynamic import.
- **Bounded input.** Files over 512 KB are rejected; prompt previews are truncated.
- **Secret hygiene.** Detected secrets are masked in evidence, never written in plaintext to the
  UI, reports, or the database; keys from `st.secrets` are never logged or rendered.
- **Local-first.** SQLite in `data/` (git-ignored), no telemetry, `gatherUsageStats = false`.
- **Network egress** happens only when you explicitly configure an LLM provider key.
- **Destructive UI actions** (clear database) require an explicit confirmation checkbox.

Found a vulnerability? Please open a private security advisory rather than a public issue.

---

## Deployment (Streamlit Community Cloud) — live

Live instance: **<https://hamid-agentshield.streamlit.app/>**

| Setting | Value |
|---|---|
| Repository / branch | `hamids-ai-automations/agentshield-ai` · `main` · first commit `658ca9b`, CI fix `52d211a` |
| Main file path | `app.py` |
| Runtime provisioned by the platform | Python 3.14.10 · streamlit 1.67.0 |
| Secrets | none — the assistant falls back to the offline knowledge base |

Pushes to `main` rebuild the app automatically. To create a separate instance: on <https://share.streamlit.io>
choose **New app**, pick the repo, branch `main`, main file `app.py`, optionally add `GEMINI_API_KEY` under
**Settings → Secrets**, and deploy.

Operational notes for the hosted instance:

- It starts on an **empty SQLite database**, so the Dashboard shows *"No scans yet"* — click **Load demo
  workspace** to populate it with sample scans, prompts and telemetry.
- `data/` is ephemeral: anything you scan on the hosted app is lost on the next rebuild or restart. Wire
  `DB_PATH` to external storage if you need retention.
- Your local `data/` directory is git-ignored and is never uploaded.

---

## Roadmap

- [ ] SARIF export for GitHub code scanning
- [ ] Configurable rule packs (per-framework templates for LangChain / CrewAI / MCP)
- [ ] Diff view: posture delta between two scans of the same agent
- [ ] Multi-tenant PostgreSQL backend
- [ ] Scheduled re-scans with regression alerts

---

## License

[MIT](LICENSE) © Muhammad Hamid

---

## Author

**Muhammad Hamid** — AI automation & Streamlit application developer

- GitHub: [@hamids-ai-automations](https://github.com/hamids-ai-automations)
- Portfolio: [marvis.web.app](https://marvis.web.app)
- WhatsApp: +92 316 7417135

Built with [Streamlit](https://streamlit.io) 1.67, Pandas, Altair, ReportLab and pytest.
*（内容由AI生成，仅供参考）*
