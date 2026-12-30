"""Minimal harmless HTTP test service for local isolated cyber-range verification."""

import html
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from urllib.parse import parse_qs, urlparse

TEST_TOKEN = os.getenv("LAB_DEMO_TOKEN", "")


class LabDemoHandler(BaseHTTPRequestHandler):
    server_version = "CyberRangeDemo/1.0"

    def _send(self, code: int, body: bytes, content_type: str = "text/plain; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Lab-App", "cyber-range-demo")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send(200, json.dumps({"status": "ok", "app": "lab-demo", "version": "1.0.0"}).encode(), "application/json")
        elif parsed.path == "/protected":
            supplied = self.headers.get("X-Lab-Test-Token", "")
            if TEST_TOKEN and supplied == TEST_TOKEN:
                self._send(200, b"authorized test access")
            else:
                self._send(401, b"unauthorized")
        elif parsed.path == "/search":
            q = parse_qs(parsed.query).get("q", [""])[0][:64]
            self._send(200, f"<html><body>result:{html.escape(q)}</body></html>".encode(), "text/html; charset=utf-8")
        elif parsed.path == "/canary/public.txt":
            self._send(200, b"LAB_CANARY_OK")
        elif parsed.path == "/redirect-outside":
            self.send_response(302)
            self.send_header("Location", "https://example.com/")
            self.end_headers()
        else:
            self._send(200, b"Cyber Range Demo App")

    def log_message(self, _fmt, *_args):
        return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), LabDemoHandler).serve_forever()
