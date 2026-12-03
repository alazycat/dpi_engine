#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# fake_sandbox.py - Minimal sandbox API stub for the integration test
#
# Implements the v1 contract from docs/FILE_SCAN_L4_SANDBOX_DESIGN.md:
#   POST /submit        -> {"id": "<correlation>"}
#   GET  /result/<id>   -> 202 while queued, then {"verdict":..., "label":...}
#
# Usage: fake_sandbox.py <port-file> [verdict] [label]
# The bound port is written to <port-file> so the caller can point
# sandbox_url at it.

import http.server
import json
import sys
import threading

PORT_FILE = sys.argv[1] if len(sys.argv) > 1 else "port"
VERDICT = sys.argv[2] if len(sys.argv) > 2 else "malicious"
LABEL = sys.argv[3] if len(sys.argv) > 3 else "fake_emotet"

state = {"polls": 0, "submits": 0}
lock = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the test output clean
        pass

    def _reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""

        if self.path != "/submit":
            self._reply(404, b'{"error":"not found"}')
            return
        # The contract requires the sha256 form field; a request without it
        # means the client broke the wire format and the test should fail.
        if b'name="sha256"' not in body:
            self._reply(400, b'{"error":"missing sha256"}')
            return

        with lock:
            state["submits"] += 1
        self._reply(200, json.dumps({"id": "sb-1"}).encode())

    def do_GET(self):
        if not self.path.startswith("/result/"):
            self._reply(404, b'{"error":"not found"}')
            return

        with lock:
            state["polls"] += 1
            queued = state["polls"] < 2

        if queued:                      # first poll: still analyzing
            self._reply(202)
            return

        self._reply(200, json.dumps({"verdict": VERDICT,
                                     "label": LABEL}).encode())


def main():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with open(PORT_FILE, "w") as fp:
        fp.write(str(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    main()
