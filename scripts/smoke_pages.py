"""Headless render smoke test.

Boots every route with ``streamlit.testing.v1.AppTest`` against a throwaway
database and fails if any page raises. This is the same check CI runs, and it
catches the class of bug unit tests cannot: a page that imports fine but blows
up while rendering.

Usage:
    python scripts/smoke_pages.py
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Point the data layer at a scratch directory *before* importing the app code.
_SCRATCH = Path(tempfile.mkdtemp(prefix="agentshield-smoke-"))
os.environ["AGENTSHIELD_DATA_DIR"] = str(_SCRATCH)
os.environ["AGENTSHIELD_DB"] = str(_SCRATCH / "agentshield.db")

from streamlit.testing.v1 import AppTest  # noqa: E402

from database import db  # noqa: E402
from modules import demo_data  # noqa: E402

PAGES = (
    "app.py",
    "app_pages/1_Dashboard.py",
    "app_pages/2_Security_Scanner.py",
    "app_pages/3_Prompt_Analyzer.py",
    "app_pages/4_Agent_Monitoring.py",
    "app_pages/5_AI_Assistant.py",
    "app_pages/6_Reports.py",
)


def main() -> int:
    db.init_db()
    demo_data.seed_demo_data(clear_first=True)

    failures = 0
    for page in PAGES:
        app = AppTest.from_file(str(ROOT / page), default_timeout=180).run()
        errors = [exc.value for exc in app.exception]
        print(f"[{'OK ' if not errors else 'FAIL'}] {page}")
        for error in errors:
            failures += 1
            print(f"       -> {error}")

    # Interactive pass: the bundled sample must scan and render a result block.
    scanner = AppTest.from_file(
        str(ROOT / "app_pages/2_Security_Scanner.py"), default_timeout=180
    ).run()
    sample = next((b for b in scanner.button if "sample" in b.label.lower()), None)
    if sample is None:
        print("[FAIL] scanner sample button missing")
        failures += 1
    else:
        scanner = sample.click().run()
        if scanner.exception:
            failures += len(scanner.exception)
            print("[FAIL] scanner interaction:", [e.value for e in scanner.exception])
        else:
            print(f"[OK ] scanner interaction rendered {len(scanner.markdown)} markdown blocks")

    print("\nRESULT:", "FAILURES PRESENT" if failures else "ALL PAGES RENDER")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
