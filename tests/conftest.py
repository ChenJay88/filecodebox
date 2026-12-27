# -*- coding: utf-8 -*-
"""Pytest fixtures providing isolated temporary DATA_DIR per test."""
import pytest

from fcb import create_app


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("TRUSTED_PROXIES", raising=False)
    monkeypatch.delenv("COOKIE_SECURE", raising=False)
    monkeypatch.delenv("ALLOW_PRIVATE_ENDPOINTS", raising=False)
    application = create_app(data_dir=str(tmp_path), start_cleanup=False)
    application.config["TESTING"] = True
    # Test volumes are far smaller than the 15 GB production disk reserve.
    with application.app_context():
        from fcb.db import set_settings
        set_settings({"min_free_disk_gb": "0"})
    return application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def admin_client(app):
    c = app.test_client()
    r = c.post("/api/admin/setup", json={"password": "StrongPassword!2026"})
    assert r.status_code == 200, r.get_data(as_text=True)
    csrf = (r.get_json() or {}).get("csrf_token", "")
    c.environ_base["HTTP_X_CSRF_TOKEN"] = csrf
    return c
