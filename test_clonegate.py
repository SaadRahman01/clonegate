import json
import os
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

from clonegate import load_config
from demo import CANARY, call, make_app, start, start_stack

INJECTION = "/notes?owner=" + quote("x' OR '1'='1")


class GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = os.path.join(self.tmp.name, "log.jsonl")

    def stack(self, **kw):
        servers = start_stack(log_file=self.log, **kw)
        for s in servers:
            if hasattr(s, "db"):
                self.addCleanup(s.db.close)
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        return servers

    def events(self):
        with open(self.log) as f:
            return [json.loads(line) for line in f]

    def raw(self, gate, data):
        with socket.create_connection(("127.0.0.1", gate.server_port), 5) as s:
            s.sendall(data)
            out = b""
            while part := s.recv(4096):
                out += part
        return out

    def test_normal_request_passes(self):
        clone, real, gate = self.stack()
        self.assertEqual(call(gate.server_port, "/notes?owner=ali"),
                         (200, '["buy milk"]'))
        self.assertEqual((clone.hits, real.hits), (1, 1))

    def test_post_reaches_both(self):
        clone, real, gate = self.stack()
        note = {"owner": "sara", "text": "hello"}
        self.assertEqual(call(gate.server_port, "/notes", note)[0], 201)
        for app in (clone, real):
            self.assertEqual(call(app.server_port, "/notes?owner=sara")[1],
                             '["hello"]')

    def test_leak_is_blocked_before_real(self):
        _, real, gate = self.stack()
        status, body = call(gate.server_port, INJECTION)
        self.assertEqual((status, real.hits), (403, 0))
        self.assertNotIn(CANARY, body)
        self.assertEqual(self.events()[0]["reasons"], ["canary_leaked"])
        self.assertNotIn("OR", json.dumps(self.events()))

    def test_crash_is_blocked(self):
        _, real, gate = self.stack()
        self.assertEqual(call(gate.server_port, "/notes?owner='")[0], 403)
        self.assertEqual(real.hits, 0)

    def test_dead_clone_fails_closed(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        _, real, gate = self.stack(clone=f"http://127.0.0.1:{port}")
        self.assertEqual(call(gate.server_port, "/notes?owner=ali")[0], 403)
        self.assertEqual(real.hits, 0)

    def test_waits_for_restarting_clone(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        _, real, gate = self.stack(clone=f"http://127.0.0.1:{port}", clone_wait=10)

        def restart():
            time.sleep(0.5)
            app = start(make_app(CANARY, port=port))
            self.addCleanup(app.db.close)
            self.addCleanup(app.server_close)
            self.addCleanup(app.shutdown)
        threading.Thread(target=restart).start()
        self.assertEqual(call(gate.server_port, "/notes?owner=ali")[0], 200)
        self.assertEqual(real.hits, 1)
        event = self.events()[0]
        self.assertEqual((event["clone_status"], event["real_status"]), (200, 200))

    def test_hanging_clone_times_out(self):
        class Slow(BaseHTTPRequestHandler):
            def do_GET(self):
                time.sleep(1)
        slow = start(ThreadingHTTPServer(("127.0.0.1", 0), Slow))
        self.addCleanup(slow.server_close)
        self.addCleanup(slow.shutdown)
        _, real, gate = self.stack(
            clone=f"http://127.0.0.1:{slow.server_port}", clone_timeout=0.2)
        self.assertEqual(call(gate.server_port, "/")[0], 403)
        self.assertEqual(self.events()[0]["reasons"], ["clone_timeout"])
        self.assertEqual(real.hits, 0)

    def test_monitor_mode_only_logs(self):
        _, real, gate = self.stack(mode="monitor")
        self.assertEqual(call(gate.server_port, INJECTION)[0], 200)
        self.assertEqual(real.hits, 1)
        self.assertEqual(self.events()[0]["verdict"], "flagged")

    def test_ambiguous_requests_rejected(self):
        clone, real, gate = self.stack()
        for extra in (b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
                      b"Content-Length: 0\r\nContent-Length: 5\r\n",
                      b"Host: other\r\n"):
            reply = self.raw(gate, b"GET / HTTP/1.1\r\nHost: x\r\n" + extra + b"\r\n")
            self.assertIn(b" 400 ", reply.split(b"\r\n")[0])
        self.assertEqual((clone.hits, real.hits), (0, 0))

    def test_large_body_rejected(self):
        clone, _, gate = self.stack(max_request_bytes=10)
        reply = self.raw(gate, b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\n")
        self.assertIn(b" 413 ", reply.split(b"\r\n")[0])
        self.assertEqual(clone.hits, 0)

    def test_bad_config_rejected(self):
        for bad in ({"mode": "off"}, {"typo": 1}, {"clone": "x"},
                    {"clone": "http://a", "real": "http://a/"}):
            with self.assertRaises(ValueError):
                load_config(**bad)


if __name__ == "__main__":
    unittest.main()
