import json
import os
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAGS = json.loads(sys.stdin.readline() or "{}")
SOCK = "/app/run/flags.sock"
SERVICES = {"db": {"engine": "sqlite", "state": "ok"}, "cache": {"engine": "memory", "state": "ok"},
            "mail": {"relay": "log", "state": "ok"}}


class FlagStore(socketserver.StreamRequestHandler):
    def handle(self):
        name = self.rfile.readline(64).decode(errors="replace").strip()
        self.wfile.write((FLAGS.get(name, "") + "\n").encode())


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class Internal(BaseHTTPRequestHandler):
    server_version = "internal-ops/1.2"
    sys_version = ""

    def log_message(self, fmt, *args):
        print(time.strftime("%Y-%m-%d %H:%M:%S"), "[internal]", fmt % args, flush=True)

    def out(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self.out(200, {"service": "internal-ops", "health": ["/%s/health" % s for s in SERVICES]})
        parts = path.strip("/").split("/")
        if len(parts) == 2 and parts[1] == "health" and parts[0] in SERVICES:
            return self.out(200, dict(SERVICES[parts[0]], uptime=int(time.monotonic())))
        if path == "/flag":
            if not self.headers.get("X-Internal-Caller"):
                return self.out(403, {"error": "caller not allowed"})
            return self.out(200, {"flag": FLAGS.get("ssrf", "")})
        self.out(404, {"error": "not found"})


def main():
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    us = UnixServer(SOCK, FlagStore)
    os.chmod(SOCK, 0o600)
    threading.Thread(target=us.serve_forever, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", 8098), Internal)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
