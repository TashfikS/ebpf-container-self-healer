"""Deliberately vulnerable demo service: /ping builds a shell command from user input (command injection)."""
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/ping":
            host = parse_qs(u.query).get("host", ["127.0.0.1"])[0]
            out = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True, capture_output=True, text=True).stdout  # BUG
            body = out.encode()
        elif u.path == "/health":
            body = b"ok"
        else:
            body = open("/app/index.html", "rb").read()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
