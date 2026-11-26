"""Report artefacts: JSON, CSV, PDF and Markdown."""

from __future__ import annotations

import csv
import io
import json

from modules import report_generator as rg
from modules import scanner


def _risky_scan():
    payload = json.dumps(
        {
            "name": "risky",
            "permissions": {"tools": ["*"], "shell": {"enabled": True}},
            "guardrails": {"human_approval": False},
            "credentials": {"api_key": "sk-live-9f2b7c4d1a8e6035"},
        }
    )
    return scanner.scan_config(payload, "risky.agent.json", notes="regression fixture")


def test_json_export_is_valid_and_complete() -> None:
    result = _risky_scan()
    payload = json.loads(rg.scan_to_json(result, extra={"analyst": "QA"}))

    assert payload["source"]["name"] == "risky.agent.json"
    assert payload["source"]["format"] == "json"
    assert payload["score"] == result.score
    assert payload["analyst"] == "QA"
    assert isinstance(payload["findings"], list)
    assert payload["findings"], "risky config must yield findings"
    first = payload["findings"][0]
    assert {"rule_id", "severity", "title"} <= set(first)


def test_csv_export_has_header_and_rows() -> None:
    result = _risky_scan()
    rows = list(csv.reader(io.StringIO(rg.findings_to_csv(result.findings))))

    assert rows[0][0] == "rule_id"
    assert "severity" in rows[0]
    assert len(rows) == len(result.findings) + 1


def test_pdf_export_returns_real_pdf() -> None:
    pdf = rg.build_pdf_report(_risky_scan(), analyst="QA", notes="automated test")
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 2000


def test_markdown_report_covers_all_sections() -> None:
    markdown = rg.build_markdown_report([_risky_scan()], analyst="QA")

    assert "AgentShield AI" in markdown
    assert "risky.agent.json" in markdown
    assert "Posture at a glance" in markdown
    assert "Fix first" in markdown
    assert str(_risky_scan().score) in markdown


def test_report_filename_is_sanitised() -> None:
    name = rg.report_filename(_risky_scan(), "pdf")
    assert name.endswith(".pdf")
    assert " " not in name
    assert rg.safe_filename_stem("../../etc/passwd") == "etc-passwd"
