"""SQLite persistence layer.

Design choices
--------------
* A fresh connection per call (``with get_conn() as conn``). Streamlit reruns the
  script on a thread pool, so a module-level connection would be a footgun;
  SQLite handles this well when WAL is enabled.
* Parameterised SQL only. No string interpolation of user values, ever.
* The schema is created idempotently on first use, so a fresh clone works
  without a migration step.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from modules.config import DATA_DIR, DB_PATH
from modules.models import (
    Finding,
    PromptAnalysis,
    ScanResult,
    TelemetryEvent,
    utc_now_iso,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    source_name   TEXT NOT NULL,
    source_format TEXT NOT NULL,
    score         INTEGER NOT NULL,
    grade         TEXT NOT NULL,
    notes         TEXT DEFAULT '',
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id     TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    category    TEXT NOT NULL,
    description TEXT DEFAULT '',
    evidence    TEXT DEFAULT '',
    remediation TEXT DEFAULT '',
    location    TEXT DEFAULT '',
    owasp_ref   TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

CREATE TABLE IF NOT EXISTS prompt_analyses (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    excerpt      TEXT NOT NULL,
    characters   INTEGER NOT NULL,
    risk_score   INTEGER NOT NULL,
    risk_level   TEXT NOT NULL,
    signal_count INTEGER NOT NULL,
    categories   TEXT DEFAULT '',
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    agent_name  TEXT NOT NULL,
    model       TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    tokens_in   INTEGER NOT NULL DEFAULT 0,
    tokens_out  INTEGER NOT NULL DEFAULT 0,
    latency_ms  INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL DEFAULT 'success',
    cost_usd    REAL NOT NULL DEFAULT 0.0,
    error_code  TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_telemetry_time ON telemetry_events(occurred_at);
"""


def db_path() -> Path:
    """Resolve the database path, creating the parent directory if needed."""
    path = Path(DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    """Yield a connection with row access by name and sane pragmas."""
    conn = sqlite3.connect(db_path(), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create tables and indexes if they do not exist yet."""
    Path(DATA_DIR).mkdir(parents=True, exist_ok=True)
    with get_conn() as conn:
        conn.executescript(_SCHEMA)


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


def save_scan(result: ScanResult) -> int:
    """Persist a scan plus its findings, returning the new scan id."""
    with get_conn() as conn:
        cursor = conn.execute(
            "INSERT INTO scans (source_name, source_format, score, grade, notes, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (
                result.source_name,
                result.source_format,
                result.score,
                result.grade,
                result.notes,
                result.created_at,
            ),
        )
        scan_id = int(cursor.lastrowid)
        conn.executemany(
            "INSERT INTO findings (scan_id, rule_id, title, severity, category, description,"
            " evidence, remediation, location, owasp_ref)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    scan_id,
                    f.rule_id,
                    f.title,
                    f.severity,
                    f.category,
                    f.description,
                    f.evidence,
                    f.remediation,
                    f.location,
                    f.owasp_ref,
                )
                for f in result.findings
            ],
        )
    return scan_id


def list_scans(limit: int = 50) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT s.*, (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS finding_count"
            " FROM scans s ORDER BY s.id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_scan(scan_id: int) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY"
            " CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2"
            " WHEN 'low' THEN 3 ELSE 4 END, rule_id",
            (scan_id,),
        ).fetchall()
    record = dict(row)
    record["findings"] = [dict(item) for item in findings]
    return record


def get_scan_findings(scan_id: int) -> list[Finding]:
    """Rebuild :class:`Finding` objects for the report generator."""
    record = get_scan(scan_id)
    if not record:
        return []
    return [
        Finding(
            rule_id=row["rule_id"],
            title=row["title"],
            severity=row["severity"],
            category=row["category"],
            description=row["description"] or "",
            evidence=row["evidence"] or "",
            remediation=row["remediation"] or "",
            location=row["location"] or "",
            owasp_ref=row["owasp_ref"] or "",
        )
        for row in record["findings"]
    ]


def recent_findings(limit: int = 40, scans: int = 25) -> list[dict[str, Any]]:
    """Findings across the most recent scans, worst first, with their source name."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT f.*, s.source_name, s.created_at FROM findings f"
            " JOIN scans s ON s.id = f.scan_id"
            " WHERE f.scan_id IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)"
            " ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
            " WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.rule_id LIMIT ?",
            (scans, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def count_scans() -> int:
    with get_conn() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0])


def score_history(limit: int = 30) -> list[dict[str, Any]]:
    """Oldest-to-newest score series for the trend chart."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, source_name, score, grade, created_at FROM scans"
            " ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in reversed(rows)]


# ---------------------------------------------------------------------------
# Prompt analyses
# ---------------------------------------------------------------------------


def save_prompt_analysis(analysis: PromptAnalysis) -> int:
    with get_conn() as conn:
        cursor = conn.execute(
            "INSERT INTO prompt_analyses (excerpt, characters, risk_score, risk_level,"
            " signal_count, categories, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                analysis.excerpt,
                len(analysis.prompt_text),
                analysis.risk_score,
                analysis.risk_level,
                analysis.signal_count,
                ", ".join(analysis.categories),
                analysis.created_at,
            ),
        )
        return int(cursor.lastrowid)


def list_prompt_analyses(limit: int = 25) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM prompt_analyses ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def prompt_risk_summary() -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS total, COALESCE(AVG(risk_score), 0) AS average,"
            " COALESCE(MAX(risk_score), 0) AS worst,"
            " SUM(CASE WHEN risk_level IN ('critical', 'high') THEN 1 ELSE 0 END) AS blocking"
            " FROM prompt_analyses"
        ).fetchone()
    return {
        "total": int(row["total"] or 0),
        "average": round(float(row["average"] or 0), 1),
        "worst": int(row["worst"] or 0),
        "blocking": int(row["blocking"] or 0),
    }


# ---------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------


def add_telemetry(event: TelemetryEvent) -> int:
    with get_conn() as conn:
        cursor = conn.execute(
            "INSERT INTO telemetry_events (occurred_at, agent_name, model, event_type,"
            " tokens_in, tokens_out, latency_ms, status, cost_usd, error_code)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event.occurred_at,
                event.agent_name,
                event.model,
                event.event_type,
                event.tokens_in,
                event.tokens_out,
                event.latency_ms,
                event.status,
                event.cost_usd,
                event.error_code,
            ),
        )
        return int(cursor.lastrowid)


def bulk_add_telemetry(events: Iterable[TelemetryEvent]) -> int:
    rows = [
        (
            e.occurred_at,
            e.agent_name,
            e.model,
            e.event_type,
            e.tokens_in,
            e.tokens_out,
            e.latency_ms,
            e.status,
            e.cost_usd,
            e.error_code,
        )
        for e in events
    ]
    if not rows:
        return 0
    with get_conn() as conn:
        conn.executemany(
            "INSERT INTO telemetry_events (occurred_at, agent_name, model, event_type,"
            " tokens_in, tokens_out, latency_ms, status, cost_usd, error_code)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
    return len(rows)


def list_telemetry(limit: int = 500) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM telemetry_events ORDER BY occurred_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def count_telemetry() -> int:
    with get_conn() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM telemetry_events").fetchone()[0])


# ---------------------------------------------------------------------------
# Dashboard + maintenance
# ---------------------------------------------------------------------------


def dashboard_stats() -> dict[str, Any]:
    """Single-round-trip statistics block for the dashboard."""
    with get_conn() as conn:
        scans = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(AVG(score), 0) AS avg_score,"
            " COALESCE(MIN(score), 0) AS min_score FROM scans"
        ).fetchone()
        severity = conn.execute(
            "SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity"
        ).fetchall()
        telemetry = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(tokens_in + tokens_out), 0) AS tokens,"
            " COALESCE(SUM(cost_usd), 0) AS cost,"
            " SUM(CASE WHEN status != 'success' THEN 1 ELSE 0 END) AS errors"
            " FROM telemetry_events"
        ).fetchone()
        prompts = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(MAX(risk_score), 0) AS worst FROM prompt_analyses"
        ).fetchone()

    severity_map = {row["severity"]: int(row["n"]) for row in severity}
    return {
        "scan_count": int(scans["n"] or 0),
        "average_score": int(round(float(scans["avg_score"] or 0))),
        "worst_score": int(scans["min_score"] or 0),
        "severity": severity_map,
        "total_findings": sum(severity_map.values()),
        "telemetry_events": int(telemetry["n"] or 0),
        "total_tokens": int(telemetry["tokens"] or 0),
        "total_cost": round(float(telemetry["cost"] or 0), 2),
        "error_events": int(telemetry["errors"] or 0),
        "prompt_count": int(prompts["n"] or 0),
        "worst_prompt_score": int(prompts["worst"] or 0),
    }


def recent_activity(limit: int = 8) -> list[dict[str, Any]]:
    """Merge the three event streams into one feed for the dashboard."""
    items: list[dict[str, Any]] = []
    for scan in list_scans(limit):
        items.append(
            {
                "when": scan["created_at"],
                "kind": "Configuration scan",
                "detail": f"{scan['source_name']} · score {scan['score']} ({scan['grade']})",
                "tone": "ok" if scan["score"] >= 80 else "warn" if scan["score"] >= 60 else "bad",
            }
        )
    for prompt in list_prompt_analyses(limit):
        items.append(
            {
                "when": prompt["created_at"],
                "kind": "Prompt analysis",
                "detail": f"risk {prompt['risk_score']} · {prompt['risk_level']}",
                "tone": "bad" if prompt["risk_level"] in {"critical", "high"} else "warn"
                if prompt["risk_level"] == "medium"
                else "ok",
            }
        )
    for event in list_telemetry(limit)[:limit]:
        items.append(
            {
                "when": event["occurred_at"],
                "kind": "Agent event",
                "detail": f"{event['agent_name']} · {event['event_type']} · {event['status']}",
                "tone": "ok" if event["status"] == "success" else "bad",
            }
        )
    items.sort(key=lambda item: str(item["when"]), reverse=True)
    return items[:limit]


def clear_database() -> None:
    """Delete every row while keeping the schema (used by the demo reset button)."""
    with get_conn() as conn:
        for table in ("findings", "scans", "prompt_analyses", "telemetry_events"):
            conn.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed table names
        conn.execute("DELETE FROM sqlite_sequence WHERE name IN"
                     " ('findings','scans','prompt_analyses','telemetry_events')")


def health() -> dict[str, Any]:
    """Lightweight check used by the sidebar status pill and the CI smoke test."""
    path = db_path()
    return {
        "path": str(path),
        "exists": path.exists(),
        "size_kb": round(path.stat().st_size / 1024, 1) if path.exists() else 0.0,
        "scans": count_scans(),
        "telemetry": count_telemetry(),
        "checked_at": utc_now_iso(),
    }
