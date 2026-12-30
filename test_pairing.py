import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from clonegate import Gate, load_config
from demo import start
from pairing import Pairs, is_token

CANARY = "CANARY-51be07"
HERE = os.path.dirname(os.path.abspath(__file__))


def fetch(port, path, data=None, headers=None):
    req = Request(f"http://127.0.0.1:{port}{path}", data, headers or {})
    try:
        with urlopen(req, timeout=5) as r:
            return r.status, r.headers, r.read().decode()
    except HTTPError as e:
        return e.code, e.headers, e.read().decode()


class LoggedInTest(unittest.TestCase):
    def run_app(self, command, secret):
        if command[0] == "php":
            return self.run_php(command[1], secret)
        p = subprocess.Popen(command + [secret], stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return int(p.stdout.readline())

    def run_php(self, script, secret):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        p = subprocess.Popen(
            ["php", "-d", f"session.save_path={tmp.name}",
             "-S", f"127.0.0.1:{port}", script],
            env={**os.environ, "SECRET": secret},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                return port
            except OSError:
                time.sleep(0.05)
        self.fail("PHP did not start")

    def stack(self, command, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = os.path.join(tmp.name, "log")
        clone = self.run_app(command, CANARY)
        real = self.run_app(command, "real secret")
        gate = start(Gate(load_config(
            listen="127.0.0.1:0", clone=f"http://127.0.0.1:{clone}",
            real=f"http://127.0.0.1:{real}", canaries=[CANARY],
            log_file=self.log, **kw)))
        self.addCleanup(gate.server_close)
        self.addCleanup(gate.shutdown)
        return gate.server_port, real

    def attack(self, gate, real, headers):
        """Normal page works; the logged-in attack never reaches real."""
        status, _, body = fetch(gate, "/file?name=mine", headers=headers)
        self.assertEqual((status, "your file" in body), (200, True))
        before = fetch(real, "/hits")[2]
        self.assertEqual(fetch(gate, "/file?name=admin", headers=headers)[0], 403)
        self.assertEqual(fetch(real, "/hits")[2], before)
        with open(self.log) as f:
            last = json.loads(f.readlines()[-1])
        self.assertEqual((last["reasons"], last["session_paired"]),
                         (["canary_leaked"], True))

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_node_json_bearer_login(self):
        gate, real = self.stack(["node", f"{HERE}/testapps/app.js"])
        token = json.loads(fetch(gate, "/login", b"{}")[2])["data"]["access_token"]
        self.attack(gate, real, {"Authorization": f"Bearer {token}"})

    @unittest.skipUnless(shutil.which("php"), "needs php")
    def test_php_session_login(self):
        gate, real = self.stack(["php", f"{HERE}/testapps/app.php"])
        cookie = fetch(gate, "/login", b"")[1]["Set-Cookie"].split(";")[0]
        self.attack(gate, real, {"Cookie": cookie})

    def python_login(self, gate):
        page = fetch(gate, "/login")[2]
        csrf = re.search('value="(.*?)"', page).group(1)
        status, headers, _ = fetch(gate, "/login", urlencode({"csrf": csrf}).encode())
        self.assertEqual(status, 200)
        return {"Cookie": headers["Set-Cookie"].split(";")[0]}

    def test_python_cookie_and_csrf_login(self):
        gate, real = self.stack([sys.executable, f"{HERE}/testapps/app.py"])
        self.attack(gate, real, self.python_login(gate))

    def test_without_pairing_the_attack_gets_through(self):
        gate, _ = self.stack([sys.executable, f"{HERE}/testapps/app.py"],
                             pair_sessions=False)
        cookie = self.python_login(gate)
        self.assertEqual(fetch(gate, "/file?name=admin", headers=cookie)[2],
                         "real secret")


class PairsTest(unittest.TestCase):
    def test_attack_strings_are_never_paired(self):
        for bad in ("' OR '1'='1' -- aaaaaaa", "../../../../etc/passwd1",
                    "<script>alert(1)</script>", "%27%20OR%201%3D1%20--%20aa",
                    "etc/passwd/etc/passwd/1", "short1"):
            self.assertFalse(is_token(bad), bad)

    def test_replies_must_agree(self):
        pairs = Pairs()
        cookie = lambda v: [("Set-Cookie", "s=" + v)]
        pairs.learn((401, cookie("c" * 20 + "1"), b""),
                    (200, cookie("r" * 20 + "1"), b""))
        self.assertFalse(pairs.map)

    def test_memory_is_bounded(self):
        pairs = Pairs(max_pairs=4)
        for i in range(50):
            pairs.learn((200, [("Set-Cookie", f"s=clone{i:020}")], b""),
                        (200, [("Set-Cookie", f"s=real{i:020}")], b""))
        self.assertLessEqual(len(pairs.map), 4)


if __name__ == "__main__":
    unittest.main()
