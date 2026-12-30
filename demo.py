#!/usr/bin/env python3
"""Runs a deliberately buggy notes app twice (clone + real) behind CloneGate.

For local demonstration only. Never deploy NotesApp.
"""
import json
import os
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from clonegate import Gate, load_config

CANARY = "CANARY-7f3a91-not-a-real-secret"


class NotesApp(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, value):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.hits += 1
        owner = parse_qs(urlsplit(self.path).query).get("owner", [""])[0]
        try:
            # BUG ON PURPOSE: user input pasted into SQL.
            rows = self.server.db.execute(
                f"SELECT text FROM notes WHERE owner = '{owner}'").fetchall()
        except sqlite3.Error:
            return self.answer(500, "database error")
        self.answer(200, [r[0] for r in rows])

    def do_POST(self):
        self.server.hits += 1
        note = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with self.server.db:
            self.server.db.execute("INSERT INTO notes VALUES (?, ?)",
                                   (note["owner"], note["text"]))
        self.answer(201, "saved")


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def make_app(admin_secret, host="127.0.0.1", port=0):
    app = ThreadingHTTPServer((host, port), NotesApp)
    app.hits = 0
    app.db = sqlite3.connect(":memory:", check_same_thread=False)
    app.db.execute("CREATE TABLE notes (owner TEXT, text TEXT)")
    app.db.executemany("INSERT INTO notes VALUES (?, ?)",
                       [("ali", "buy milk"), ("admin", admin_secret)])
    app.db.commit()
    return app


def start_app(admin_secret):
    return start(make_app(admin_secret))


def start_stack(**overrides):
    clone, real = start_app(CANARY), start_app("the real admin secret")
    options = {
        "listen": "127.0.0.1:0",
        "clone": f"http://127.0.0.1:{clone.server_port}",
        "real": f"http://127.0.0.1:{real.server_port}",
        "canaries": [CANARY],
    }
    options.update(overrides)
    return clone, real, start(Gate(load_config(**options)))


def call(port, path, data=None):
    body = None if data is None else json.dumps(data).encode()
    try:
        with urlopen(Request(f"http://127.0.0.1:{port}{path}", body)) as r:
            return r.status, r.read().decode()
    except HTTPError as e:
        return e.code, e.read().decode()


if __name__ == "__main__":
    if sys.argv[1:2] == ["serve"]:  # used by the Docker demo
        make_app(os.environ["SECRET"], "0.0.0.0", int(sys.argv[2])).serve_forever()
    clone, real, gate = start_stack()
    for label, owner in [("Normal request", "ali"),
                         ("Data-stealing request", "x' OR '1'='1"),
                         ("Crashing request", "'")]:
        before = real.hits
        status, body = call(gate.server_port, "/notes?owner=" + quote(owner))
        reached = "yes" if real.hits > before else "NO"
        print(f"{label}\n  reply: {status} {body}\n  reached real project: {reached}\n")
