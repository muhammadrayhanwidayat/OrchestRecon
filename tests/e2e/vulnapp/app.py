#!/usr/bin/env python3
"""Deliberately vulnerable Flask app for OrchestRecon e2e tests.

DO NOT deploy anywhere reachable. Every endpoint here is intentionally broken.
"""

import sqlite3
import urllib.request

from flask import Flask, Response, jsonify, request

app = Flask(__name__)

_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB.executescript("""
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, is_admin INTEGER);
INSERT INTO users VALUES (1,'alice','alice@example.com',0),(2,'bob','bob@example.com',0),
                         (3,'root','root@example.com',1);
""")


@app.get("/")
def index():
    return (
        '<a href="/search?q=hi">search</a> '
        '<a href="/user?id=1">user</a> '
        '<a href="/go?next=/dashboard">go</a> '
        '<a href="/file?path=readme.txt">file</a> '
        '<a href="/fetch?url=http://127.0.0.1:8000/readme.txt">fetch</a> '
        '<a href="/api/openapi.json">api</a>'
    )


@app.get("/search")
def search():
    # reflected XSS: q echoed unencoded
    q = request.args.get("q", "")
    return f"<html><body>Results for: {q}</body></html>"


@app.get("/user")
def user():
    # error-based SQLi: id concatenated straight into the query
    uid = request.args.get("id", "1")
    try:
        rows = _DB.execute(f"SELECT id,name,email FROM users WHERE id = {uid}").fetchall()
    except sqlite3.Error as e:
        return Response(f"SQL error: {e}", status=500)
    return jsonify(rows)


@app.get("/go")
def go():
    # open redirect
    return Response(status=302, headers={"Location": request.args.get("next", "/")})


@app.get("/fetch")
def fetch():
    # SSRF: server fetches an arbitrary URL
    url = request.args.get("url", "")
    try:
        with urllib.request.urlopen(url, timeout=3) as r:  # noqa: S310
            return Response(r.read()[:2000], content_type="text/plain")
    except Exception as e:  # noqa: BLE001
        return Response(f"fetch failed: {e}", status=502)


@app.get("/file")
def read_file():
    # path traversal
    name = request.args.get("path", "readme.txt")
    try:
        with open(name) as fh:  # noqa: PTH123
            return Response(fh.read()[:4000], content_type="text/plain")
    except OSError as e:
        return Response(str(e), status=404)


@app.get("/api/openapi.json")
def spec():
    return jsonify({
        "openapi": "3.0.0",
        "servers": [{"url": request.host_url.rstrip("/") + "/api"}],
        "paths": {
            "/users/{id}": {"get": {"parameters": [
                {"name": "id", "in": "path", "schema": {"type": "integer"}}]}},
            "/me": {"get": {}},
        },
    })


@app.get("/api/users/<int:uid>")
def api_user(uid):
    # BOLA: no ownership check
    row = _DB.execute("SELECT id,name,email,is_admin FROM users WHERE id=?", (uid,)).fetchone()
    return (jsonify({"id": row[0], "name": row[1], "email": row[2], "is_admin": bool(row[3])})
            if row else (Response(status=404)))


@app.get("/api/me")
def api_me():
    return jsonify({"id": 1, "name": "alice", "email": "alice@example.com"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)  # noqa: S104
