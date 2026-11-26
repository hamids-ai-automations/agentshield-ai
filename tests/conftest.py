"""Shared pytest fixtures.

The data directory is redirected to a throwaway path *before* ``modules.config``
is imported, so the suite never touches ``data/agentshield.db``.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP_DIR = Path(tempfile.mkdtemp(prefix="agentshield-tests-"))
os.environ["AGENTSHIELD_DATA_DIR"] = str(_TMP_DIR)
os.environ["AGENTSHIELD_DB"] = str(_TMP_DIR / "test-agentshield.db")

import pytest  # noqa: E402

from database import db  # noqa: E402


@pytest.fixture()
def clean_db():
    """Empty database before and after each test that writes."""
    db.init_db()
    db.clear_database()
    yield db
    db.clear_database()
