#!/usr/bin/env python3
"""CloneGate: every request hits a disposable clone first.

Only if the clone survives it does the request reach the real project.
Python standard library only.
"""
import argparse
import http.client
import json
import re
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from pairing import Pairs

DEFAULTS = {
    "listen": "127.0.0.1:8080",
    "clone": "http://127.0.0.1:9001",
    "real": "http://127.0.0.1:9002",
    "mode": "enforce",              # "enforce" blocks, "monitor" only logs
    "clone_timeout": 3.0,
    "clone_wait": 0,                # seconds to wait for a restarting clone
    "real_timeout": 30.0,
    "max_request_bytes": 1_000_000,
    "max_response_bytes": 5_000_000,
    "canaries": [],                 # fake secrets that exist only in the clone
    "leak_patterns": [
        r"Traceback \(most recent call last\)",
        r"You have an error in your SQL syntax",
        r"(?i)sqlite3?\.OperationalError",
        r"root:[^:\n]*:0:0:",
    ],
    "strip_from_clone": [],         # e.g. ["authorization", "cookie"]
    "pair_sessions": True,          # keep users logged in on the clone too
    "log_file": "clonegate.jsonl",  # "-" prints to the terminal
}
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection",
}
# Always replaced or dropped before forwarding.
REPLACED = {"content-length", "expect", "x-forwarded-for"}


class TooLarge(Exception):
    pass


class CantConnect(OSError):
    """No connection was made, so nothing was sent."""


def load_config(path=None, **overrides):
    cfg = dict(DEFAULTS)
    if path:
        with open(path, encoding="utf-8") as f:
            cfg.update(json.load(f))
    cfg.update(overrides)
    unknown = set(cfg) - set(DEFAULTS)
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    if cfg["mode"] not in ("enforce", "monitor"):
        raise ValueError("mode must be 'enforce' or 'monitor'")
    for key in ("clone", "real"):
        url = urlsplit(cfg[key])
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ValueError(f"{key} must be an http(s) URL")
        if url.path not in ("", "/"):
            raise ValueError(f"{key} must not contain a path")
    if cfg["clone"].rstrip("/") == cfg["real"].rstrip("/"):
        raise ValueError("clone and real must be different servers")
    if any(not c for c in cfg["canaries"]):
        raise ValueError("canaries must not be empty strings")
    return cfg


def send_upstream(base, method, path, headers, body, timeout, limit=None):
    """Send one request. Returns (status, headers, body)."""
    url = urlsplit(base)
    cls = (http.client.HTTPSConnection if url.scheme == "https"
           else http.client.HTTPConnection)
    conn = cls(url.hostname, url.port, timeout=timeout)
    deadline = time.monotonic() + timeout
    try:
        try:
            conn.connect()
        except OSError as e:
            raise CantConnect(str(e)) from e
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in headers:
            conn.putheader(name, value)
        if body or method in ("POST", "PUT", "PATCH"):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body or None)
        resp = conn.getresponse()
        chunks, size = [], 0
        while chunk := resp.read1(65536):
            size += len(chunk)
            if limit is not None and size > limit:
                raise TooLarge
            if time.monotonic() > deadline:
                raise TimeoutError
            chunks.append(chunk)
        return resp.status, resp.getheaders(), b"".join(chunks)
    finally:
        conn.close()


def judge(cfg, status, headers, body):
    """Return the reasons the clone's response looks unsafe."""
    reasons = []
    if status >= 500:
        reasons.append(f"clone_error_{status}")
    text = "\n".join(f"{k}: {v}" for k, v in headers)
    text += "\n" + body.decode("utf-8", "replace")
    if any(c in text for c in cfg["canaries"]):
        reasons.append("canary_leaked")
    for i, pattern in enumerate(cfg["leak_patterns"]):
        if re.search(pattern, text):
            reasons.append(f"leak_pattern_{i}")
    return reasons


def for_clone(pairs, path, headers, body):
    """Swap real session values for the clone's own.

    Also returns whether the request's login was paired (None: no login sent).
    """
    path, _ = pairs.translate(path)
    out, sent, paired = [], False, False
    for name, value in headers:
        value, swaps = pairs.translate(value)
        if name.lower() in ("cookie", "authorization"):
            sent, paired = True, paired or swaps > 0
        out.append((name, value))
    text, _ = pairs.translate(body.decode("latin-1"))
    return path, out, text.encode("latin-1"), paired if sent else None


def test_on_clone(cfg, method, path, headers, body):
    """Return (reasons to block, clone's reply or None)."""
    # Plain, complete responses only: compressed or partial ones hide leaks.
    drop = {"accept-encoding", "range", "if-range", "if-none-match",
            "if-modified-since"} | {h.lower() for h in cfg["strip_from_clone"]}
    clone_headers = [(k, v) for k, v in headers if k.lower() not in drop]
    clone_headers.append(("Accept-Encoding", "identity"))
    give_up = time.monotonic() + cfg["clone_wait"]
    try:
        while True:
            try:
                result = send_upstream(
                    cfg["clone"], method, path, clone_headers, body,
                    cfg["clone_timeout"], cfg["max_response_bytes"])
                break
            except CantConnect:
                # Safe to retry: the clone never saw the request.
                if time.monotonic() >= give_up:
                    raise
                time.sleep(0.25)
    except TooLarge:
        return ["clone_response_too_large"], None
    except TimeoutError:
        return ["clone_timeout"], None
    except (OSError, http.client.HTTPException):
        return ["clone_crashed_or_unreachable"], None
    return judge(cfg, *result), result


class Handler(BaseHTTPRequestHandler):
    server_version = "CloneGate"
    sys_version = ""
    timeout = 30

    def log_message(self, *args):
        pass

    def reply(self, status, message, request_id):
        data = json.dumps({"error": message, "request_id": request_id}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def read_request(self, cfg):
        """Return (headers, body), or raise ValueError if malformed."""
        # Ambiguous framing could make clone and real see different requests.
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("chunked requests are not supported")
        lengths = self.headers.get_all("Content-Length") or ["0"]
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise ValueError("bad Content-Length")
        length = int(lengths[0])
        if length > cfg["max_request_bytes"]:
            raise TooLarge
        if len(self.headers.get_all("Host") or []) != 1:
            raise ValueError("exactly one Host header required")
        if not self.path.startswith("/"):
            raise ValueError("bad request target")
        for name, value in self.headers.items():
            if "\r" in value or "\n" in value:
                raise ValueError("folded header")
        self.path.encode("ascii")   # UnicodeEncodeError is a ValueError
        if re.search(r"[\x00-\x20\x7f]", self.path):
            raise ValueError("bad request target")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("incomplete body")
        named = {t.strip().lower()
                 for v in self.headers.get_all("Connection") or []
                 for t in v.split(",")}
        skip = HOP_BY_HOP | REPLACED | named - {"host"}
        headers = [(k, v) for k, v in self.headers.items()
                   if k.lower() not in skip]
        headers.append(("X-Forwarded-For", self.client_address[0]))
        return headers, body

    def handle_request(self):
        cfg, rid, start = self.server.cfg, uuid.uuid4().hex[:12], time.monotonic()
        try:
            headers, body = self.read_request(cfg)
        except TooLarge:
            self.record(rid, "rejected", ["request_too_large"], start)
            return self.reply(413, "request too large", rid)
        except ValueError:
            self.record(rid, "rejected", ["malformed_request"], start)
            return self.reply(400, "malformed request", rid)

        pairs, paired = self.server.pairs, None
        path2, headers2, body2 = self.path, headers, body
        if pairs:
            path2, headers2, body2, paired = for_clone(
                pairs, self.path, headers, body)
            # Only gzip, so that the real reply can be read for pairing.
            headers = [(k, "gzip" if "gzip" in v.lower() else "identity")
                       if k.lower() == "accept-encoding" else (k, v)
                       for k, v in headers]
        reasons, clone_reply = test_on_clone(
            cfg, self.command, path2, headers2, body2)
        if reasons and cfg["mode"] == "enforce":
            self.record(rid, "blocked", reasons, start, paired, clone_reply)
            return self.reply(403, "blocked by CloneGate", rid)
        verdict = "flagged" if reasons else "passed"
        gate_ms = round((time.monotonic() - start) * 1000, 1)
        try:
            status, resp_headers, data = send_upstream(
                cfg["real"], self.command, self.path, headers, body,
                cfg["real_timeout"])
        except (OSError, http.client.HTTPException):
            self.record(rid, verdict, reasons, start, paired, clone_reply,
                        502, gate_ms)
            return self.reply(502, "real project unavailable", rid)
        self.record(rid, verdict, reasons, start, paired, clone_reply,
                    status, gate_ms)
        if pairs and clone_reply:
            pairs.learn(clone_reply, (status, resp_headers, data))
        self.send_response_only(status)
        for name, value in resp_headers:
            low = name.lower()
            if low in HOP_BY_HOP:
                continue
            if low == "content-length" and self.command != "HEAD":
                continue
            self.send_header(name, value)
        if self.command != "HEAD" and status not in (204, 304):
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def record(self, rid, verdict, reasons, start, paired=None,
               clone_reply=None, real_status=None, gate_ms=None):
        # Query strings, headers and bodies are left out: they can hold secrets.
        self.server.write_log({
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "id": rid, "client": self.client_address[0],
            "method": self.command, "path": self.path.split("?")[0],
            "verdict": verdict, "reasons": reasons,
            "session_paired": paired,
            # If these differ, the clone may not have tested the same thing.
            "clone_status": clone_reply[0] if clone_reply else None,
            "real_status": real_status,
            "gate_ms": gate_ms if gate_ms is not None
            else round((time.monotonic() - start) * 1000, 1),
        })

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = \
        handle_request


class Gate(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.pairs = Pairs() if cfg["pair_sessions"] else None
        host, port = cfg["listen"].rsplit(":", 1)
        super().__init__((host, int(port)), Handler)

    def write_log(self, event):
        if self.cfg["log_file"] == "-":
            with self.lock:
                print(json.dumps(event), flush=True)
            return
        with self.lock, open(self.cfg["log_file"], "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-c", "--config", help="JSON config file")
    args = parser.parse_args()
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as e:
        sys.exit(f"config error: {e}")
    gate = Gate(cfg)
    print(f"CloneGate ({cfg['mode']}) on http://{cfg['listen']}: "
          f"clone {cfg['clone']} -> real {cfg['real']}", flush=True)
    try:
        gate.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
