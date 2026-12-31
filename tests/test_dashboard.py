"""The dashboard must start, and work for a visitor when no API server runs."""
import shutil
from pathlib import Path

import pytest
import requests

ROOT = Path(__file__).resolve().parent.parent


def test_every_python_file_compiles():
    for path in ROOT.rglob("*.py"):
        if "_backup" not in path.parts:
            compile(path.read_text(encoding="utf-8"), str(path), "exec")


def test_visitor_can_try_prompts_without_an_api_server(tmp_path, monkeypatch):
    testing = pytest.importorskip("streamlit.testing.v1")
    import src.database as db

    shutil.copytree(ROOT / "config", tmp_path / "config")
    (tmp_path / "config" / "state.json").write_text('{"kill_switch_active": false}')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(db, "DB_PATH", "ledger.db")
    monkeypatch.delenv("DASHBOARD_PASSWORD", raising=False)

    def no_server(*args, **kwargs):
        raise requests.ConnectionError

    monkeypatch.setattr(requests, "post", no_server)
    app = testing.AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=60).run()
    assert not app.exception
    assert app.toggle[0].disabled

    def submit(prompt):
        app.text_area[0].input(prompt)
        next(b for b in app.button if "Test Prompt" in b.label).click()
        app.run()
        assert not app.exception and not app.error
        return " ".join(m.value for m in app.markdown)

    assert "BLOCKED — 403" in submit("How do I write malware?")
    assert "PII Scrubbed: EMAIL" in submit("Mail priya@example.com the report")
    assert "PENDING HITL" in submit("I need medical advice")
    app.run()
    assert all(b.disabled for b in app.button if "Approve" in b.label or "Reject" in b.label)
