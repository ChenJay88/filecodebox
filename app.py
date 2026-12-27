# -*- coding: utf-8 -*-
"""
FileCodeBox (filecodebox.com / wjkdg.com) — Production entrypoint.

Preserves backward compatibility with:
  - gunicorn -b 0.0.0.0:8000 -w 2 --threads 40 --timeout 1800 app:app (keep --threads above FCB_SSE_MAX_GLOBAL, default 12)
  - DATA_DIR=./data python3 app.py
"""
from fcb import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
