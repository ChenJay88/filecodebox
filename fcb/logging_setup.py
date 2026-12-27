# -*- coding: utf-8 -*-
"""Structured logging toggle: FCB_LOG_FORMAT=text|json, FCB_LOG_LEVEL.

Default text/WARNING preserves historical behavior (gunicorn stderr).
JSON mode emits one object per line with allowlisted fields only; a
redaction filter scrubs bearer tokens / fcb_ tokens / dl_token values
from messages so secrets never reach log pipelines.
"""
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone

_REDACT = [
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+"), "Bearer [redacted]"),
    (re.compile(r"fcb_[A-Za-z0-9_\-]{8,}"), "fcb_[redacted]"),
    (re.compile(r"(dl_token=)[^&\s\"']+"), r"\1[redacted]"),
]
_EXTRA_KEYS = ("event", "request_id", "method", "route", "status", "duration_ms", "token_id", "scope")


class _RedactFilter(logging.Filter):
    def filter(self, record):
        try:
            msg = record.getMessage()
        except Exception:
            return True
        redacted = msg
        for pat, repl in _REDACT:
            redacted = pat.sub(repl, redacted)
        if redacted != msg:
            record.msg = redacted
            record.args = ()
        return True


class _JsonFormatter(logging.Formatter):
    def format(self, record):
        out = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key in _EXTRA_KEYS:
            val = getattr(record, key, None)
            if val is not None:
                out[key] = val
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, ensure_ascii=False)


def configure_logging():
    """Idempotent: repeated create_app() must not stack handlers."""
    fmt = (os.environ.get("FCB_LOG_FORMAT") or "text").strip().lower()
    level_name = (os.environ.get("FCB_LOG_LEVEL") or "WARNING").strip().upper()
    level = getattr(logging, level_name, logging.WARNING)
    logger = logging.getLogger("filecodebox")
    logger.setLevel(level)
    logger.propagate = False
    for handler in list(logger.handlers):
        if getattr(handler, "_fcb_managed", False):
            logger.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler._fcb_managed = True
    handler.addFilter(_RedactFilter())
    if fmt == "json":
        handler.setFormatter(_JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logger.addHandler(handler)
    return logger
