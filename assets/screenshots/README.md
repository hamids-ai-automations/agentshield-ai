# Screenshots

Six full-page captures from the running app, one per route. Committed so the root README renders.

| File | Route | Page |
|---|---|---|
| `01-dashboard.png` | `/` | Dashboard (portfolio posture) |
| `02-scanner.png` | `/scanner` | Security Scanner |
| `03-prompts.png` | `/prompts` | Prompt Analyzer |
| `04-monitoring.png` | `/monitoring` | Agent Monitoring |
| `05-assistant.png` | `/assistant` | AI Assistant |
| `06-reports.png` | `/reports` | Reports |

How they were taken (2026-11-27): Chromium headless, viewport 1600×1000, `deviceScaleFactor=1`,
`full_page=True`, light theme, Streamlit scroll containers expanded
(`stApp` / `stAppViewContainer` / `stMain` / `stMainBlockContainer` → `height:auto; overflow:visible`) and the
toolbar/status widgets hidden. Captured against a database holding three saved scans and 22 findings, in
read-only mode — the destructive `Load demo workspace` action was **not** triggered.

Regenerate with any browser automation: start the app (`streamlit run app.py`), visit each route, wait for
charts, expand the containers, then capture full-page. Keep the browser chrome out of frame.
