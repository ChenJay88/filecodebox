"""Regression: collect-box submit must show upload progress.

The drop/submit flow used fetch() (which cannot report upload progress)
and the page had no progress element, so large submissions looked hung.
It now submits via XHR with xhr.upload.onprogress driving #colProgBar,
mirroring the send/inbox flows.
"""
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "static"


def test_collect_submit_progress_ui_present():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert 'id="colProgWrap"' in html
    assert 'id="colProgBar"' in html
    # progress element sits in the collect drop view, after submit button
    assert html.index('id="btnColSubmit"') < html.index('id="colProgWrap"')


def test_collect_submit_uses_xhr_upload_progress():
    js = (STATIC / "features.js").read_text(encoding="utf-8")
    submit = js[js.index('$("btnColSubmit").onclick'):]
    submit = submit[:submit.index("let activeMgr")]
    assert "new XMLHttpRequest()" in submit
    assert "xhr.upload.onprogress" in submit
    assert '$("colProgWrap")' in submit and '$("colProgBar")' in submit
    # Turnstile/ticket headers still mirrored (H3 pre-parse validation)
    assert "authHeaders(auth)" in submit
    # no fetch() upload left in the submit handler
    assert "await fetch(" not in submit
