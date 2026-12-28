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


def test_download_button_label_is_plain_download():
    import json
    for f in (STATIC / "i18n").glob("*.json"):
        d = json.loads(f.read_text(encoding="utf-8"))
        label = d["download_btn"]
        assert "按钮" not in label and "button" not in label.lower(), (f, label)


def test_inbox_download_all_present():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert 'id="ibBtnDownloadAll"' in html
    assert 'id="ibAllProgWrap"' in html and 'id="ibAllProgBar"' in html
    js = (STATIC / "inbox.js").read_text(encoding="utf-8")
    assert "async function ibDownloadAll" in js
    assert "async function ibBuildZip" in js
    # only shown for multi-file inboxes, decrypts per file to blob
    assert "j.files.length > 1" in js
    assert "toBlob: true" in js
    # per-file failures don't abort the whole bundle
    assert "failed.push(meta.name)" in js


def test_footer_qq_group_next_to_telegram():
    import json
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert 'id="qqGroupBtn"' in html and 'data-qq-group="71065803"' in html
    # sits beside the Telegram link inside the footer links row
    assert html.index("footer-links") < html.index("t.me/wjkdg") < html.index("qqGroupBtn")
    for f in (STATIC / "i18n").glob("*.json"):
        d = json.loads(f.read_text(encoding="utf-8"))
        # label is just "join QQ group" wording; number only copied on click
        assert "71065803" not in d["footer_qq"], (f, d.get("footer_qq"))
        assert "QQ" in d["footer_qq"], (f, d.get("footer_qq"))
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "copyTextSafe(num)" in js  # click copies the group number
