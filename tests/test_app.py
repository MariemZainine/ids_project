#!/usr/bin/env python3
"""Basic smoke test for `web/app.py` using Flask test client.

Usage:
  Use the project's virtualenv Python to run this script so dependencies
  (Flask) are available, e.g. `env/bin/python tests/test_app.py`.

This script:
 - Ensures the SQLite DB at `DB_PATH` exists and has the `alerts` table.
 - Loads `web/app.py` as a module and uses its `app` test client to GET '/'.
 - Exits with code 0 on success, non-zero on failure and prints helpful output.
"""
import os
import sys
import sqlite3
import importlib.util


def prepare_db(repo_root):
    # ensure config is importable
    sys.path.insert(0, repo_root)
    from config import DB_PATH

    db_path = os.path.join(repo_root, DB_PATH)
    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            src_ip TEXT,
            alert_type TEXT,
            severity TEXT
        )
        """
    )
    conn.commit()
    conn.close()
    return db_path


def load_app(repo_root):
    app_path = os.path.join(repo_root, "web", "app.py")
    spec = importlib.util.spec_from_file_location("web_app", app_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.app


def main():
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    print("Repo root:", repo_root)

    db_path = prepare_db(repo_root)
    print("Prepared DB at:", db_path)

    try:
        app = load_app(repo_root)
    except Exception as e:
        print("Failed to load web/app.py:", e)
        sys.exit(2)

    client = app.test_client()
    resp = client.get("/")
    print("GET / ->", resp.status_code)

    if resp.status_code != 200:
        print(resp.data.decode("utf-8", errors="replace"))
        sys.exit(3)

    if b"Intrusion Detection System" in resp.data:
        print("Success: expected header found in response.")
        sys.exit(0)
    else:
        print("Warning: expected header not found. Response preview:")
        print(resp.data.decode("utf-8", errors="replace")[:1000])
        sys.exit(4)


if __name__ == "__main__":
    main()
