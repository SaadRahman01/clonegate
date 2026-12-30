# Deliberately buggy test app (Python): HTML form login with cookie and CSRF.
# Usage: python3 app.py SECRET   Never deploy.
import base64
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

sessions, csrf_tokens, hits = set(), set(), 0


def new_token():
    return base64.urlsafe_b64encode(os.urandom(31)).decode()


class App(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, text, cookie=None):
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", f"sid={cookie}; HttpOnly")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        global hits
        if self.path == "/hits":
            return self.send(200, str(hits))
        hits += 1
        if self.path == "/login":
            token = new_token()
            csrf_tokens.add(token)
            return self.send(200, f'<input type="hidden" name="csrf" value="{token}">')
        if self.headers.get("Cookie", "").removeprefix("sid=") not in sessions:
            return self.send(401, "please log in")
        # BUG ON PURPOSE: any logged-in user can read the admin file.
        self.send(200, sys.argv[1] if self.path == "/file?name=admin" else "your file")

    def do_POST(self):
        global hits
        hits += 1
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        if form.get("csrf", [""])[0] not in csrf_tokens:
            return self.send(403, "bad csrf token")
        session = new_token()
        sessions.add(session)
        self.send(200, "welcome", session)


server = ThreadingHTTPServer(("127.0.0.1", 0), App)
print(server.server_port, flush=True)
server.serve_forever()
