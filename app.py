# -*- coding: utf-8 -*-
"""
FileCodeBox (filecodebox.com / wjkdg.com) — Production entrypoint.

Preserves backward compatibility with:
  - gunicorn -b 0.0.0.0:8000 -w 4 --threads 8 --timeout 300 app:app
  - DATA_DIR=./data python3 app.py
"""
from fcb import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
