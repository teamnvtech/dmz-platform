#!/usr/bin/env python3
"""Lab firewall device simulator (standard library only).

Answers like the *read-only configuration export interface* of a firewall so
the platform's live collectors can be exercised without vendor images or
licenses. It is NOT a firewall emulator: it serves a configuration file through
the same endpoints, authentication and response shapes the real product uses.

    VENDOR        paloalto | fortigate | checkpoint | cisco_asa | opnsense | http
                  | iptables-live | nftables-live
    CONFIG_FILE   configuration served (re-read on every request, so edits to the
                  file show up as configuration drift on the next collection)
    SIM_USER / SIM_SECRET   credentials the device accepts
    PORT          listen port (default 8443)

``iptables-live`` and ``nftables-live`` are not simulations: at start they load
CONFIG_FILE into the container's kernel (needs NET_ADMIN) and then serve the
*live* ruleset from ``iptables-save`` / ``nft list ruleset``.
"""

from __future__ import annotations

import base64
import hmac
import json
import os
import secrets
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape

SESSIONS: set[str] = set()


def eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


class Device(BaseHTTPRequestHandler):
    server_version = "fwsim/1.0"
    vendor = "http"
    config_file = Path("/config")
    user = "admin"
    secret = "lab-secret"  # noqa: S105 - lab default, overridden by SIM_SECRET
    api_key = secrets.token_hex(16)

    # ------------------------------------------------------------ helpers
    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write(f"{self.vendor} {self.address_string()} {fmt % args}\n")

    def config(self) -> bytes:
        if self.vendor == "iptables-live":
            return subprocess.run(["iptables-save"], capture_output=True, check=True).stdout  # noqa: S603, S607
        if self.vendor == "nftables-live":
            return subprocess.run(["nft", "list", "ruleset"], capture_output=True, check=True).stdout  # noqa: S603, S607
        return self.config_file.read_bytes()

    def send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, code: int, obj: object) -> None:
        self.send(code, json.dumps(obj).encode())

    def body(self) -> bytes:
        return self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1_000_000))

    def basic_ok(self) -> bool:
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return False
        try:
            u, _, p = base64.b64decode(h[6:]).decode().partition(":")
        except ValueError:
            return False
        return eq(u, self.user) and eq(p, self.secret)

    def bearer_ok(self) -> bool:
        return eq(self.headers.get("Authorization", ""), f"Bearer {self.secret}")

    # ------------------------------------------------------------- routes
    def do_GET(self) -> None:  # noqa: N802
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        v = self.vendor
        if url.path == "/healthz":
            return self.send(200, b"ok", "text/plain")
        if v == "paloalto" and url.path.rstrip("/") == "/api" and q.get("type") == "export":
            if not eq(self.headers.get("X-PAN-KEY", q.get("key", "")), self.api_key):
                return self.send(403, b'<response status="error" code="403"><result><msg>Invalid Credential</msg></result></response>', "application/xml")
            return self.send(200, self.config(), "application/xml")
        if v == "fortigate" and url.path == "/api/v2/monitor/system/config/backup":
            if not self.bearer_ok():
                return self.send_json(401, {"http_status": 401, "status": "error"})
            return self.send(200, self.config(), "text/plain")
        if v == "opnsense" and url.path == "/api/core/backup/download/this":
            if not self.basic_ok():
                return self.send_json(401, {"status": 401, "message": "Authentication Failed"})
            return self.send(200, self.config(), "application/xml")
        if v in {"http", "iptables-live", "nftables-live"} and url.path == "/config":
            if not self.basic_ok():
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="config"')
                self.end_headers()
                return None
            return self.send(200, self.config(), "text/plain")
        return self.send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        url = urlsplit(self.path)
        raw = self.body()
        v = self.vendor
        if v == "paloalto" and url.path.rstrip("/") == "/api":
            form = {k: x[0] for k, x in parse_qs(raw.decode()).items()}
            if form.get("type") == "keygen":
                if eq(form.get("user", ""), self.user) and eq(form.get("password", ""), self.secret):
                    return self.send(200, f'<response status="success"><result><key>{escape(self.api_key)}</key></result></response>'.encode(), "application/xml")
                return self.send(403, b'<response status="error" code="403"><result><msg>Invalid Credential</msg></result></response>', "application/xml")
        if v == "cisco_asa" and url.path == "/api/cli":
            if not self.basic_ok():
                return self.send_json(401, {"messages": [{"level": "Error", "code": "AUTHENTICATION-FAILED"}]})
            cmds = json.loads(raw or b"{}").get("commands", [])
            if cmds != ["show running-config"]:  # the simulator is read-only by construction
                return self.send_json(400, {"messages": [{"level": "Error", "details": "only 'show running-config' is supported by the simulator"}]})
            return self.send_json(200, {"response": [self.config().decode()]})
        if v == "checkpoint" and url.path.startswith("/web_api/"):
            cmd = url.path.rsplit("/", 1)[-1]
            data = json.loads(raw or b"{}")
            if cmd == "login":
                if eq(data.get("user", ""), self.user) and eq(data.get("password", ""), self.secret):
                    sid = secrets.token_urlsafe(24)
                    SESSIONS.add(sid)
                    return self.send_json(200, {"sid": sid, "read-only": True, "session-timeout": 600})
                return self.send_json(400, {"code": "err_login_failed", "message": "Authentication to server failed."})
            sid = self.headers.get("X-chkp-sid", "")
            if sid not in SESSIONS:
                return self.send_json(401, {"code": "generic_err_wrong_session_id", "message": "Wrong session id"})
            if cmd == "logout":
                SESSIONS.discard(sid)
                return self.send_json(200, {"message": "OK"})
            if cmd == "show-access-rulebase":
                doc = json.loads(self.config())
                if data.get("name") not in (None, doc.get("name")):
                    return self.send_json(404, {"code": "generic_err_object_not_found", "message": "Requested object not found"})
                # Page over top-level sections like the real API (limit/offset, from/to/total).
                top = doc.get("rulebase", [])
                off, lim = int(data.get("offset", 0)), int(data.get("limit", 50))
                page = top[off : off + lim]
                return self.send_json(200, {"uid": "sim-layer", "name": doc.get("name"), "rulebase": page,
                                            "objects-dictionary": doc.get("objects-dictionary", []),
                                            "from": off + 1 if page else 0, "to": off + len(page), "total": len(top)})
        return self.send_json(404, {"error": "not found"})


def load_live_rules(vendor: str, config_file: Path, port: int) -> None:
    """Load the ruleset into this container's kernel, then allow the config agent."""
    mgmt = os.environ.get("MGMT_CIDR", "10.99.0.0/24")
    if vendor == "iptables-live":
        subprocess.run(["iptables-restore", str(config_file)], check=True)  # noqa: S603, S607
        subprocess.run(["iptables", "-I", "INPUT", "1", "-s", mgmt, "-p", "tcp", "--dport", str(port),  # noqa: S603, S607
                        "-m", "comment", "--comment", "config agent (mgmt only)", "-j", "ACCEPT"], check=True)
    else:
        subprocess.run(["nft", "flush", "ruleset"], check=True)  # noqa: S603, S607
        subprocess.run(["nft", "-f", str(config_file)], check=True)  # noqa: S603, S607
        subprocess.run(["nft", "insert", "rule", "inet", "filter", "input", "ip", "saddr", mgmt, "tcp", "dport", str(port),  # noqa: S603, S607
                        "accept", "comment", '"config agent (mgmt only)"'], check=True)


def make_server(vendor: str, config_file: Path, user: str, secret: str, port: int, host: str = "0.0.0.0") -> ThreadingHTTPServer:  # noqa: S104
    handler = type("Handler", (Device,), {"vendor": vendor, "config_file": config_file, "user": user, "secret": secret,
                                          "api_key": secrets.token_hex(16)})
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    vendor = os.environ.get("VENDOR", "http")
    config_file = Path(os.environ.get("CONFIG_FILE", "/config"))
    port = int(os.environ.get("PORT", "8443"))
    if vendor in {"iptables-live", "nftables-live"}:
        load_live_rules(vendor, config_file, port)
    srv = make_server(vendor, config_file, os.environ.get("SIM_USER", "admin"), os.environ.get("SIM_SECRET", "lab-secret"), port)
    print(f"fwsim: {vendor} serving {config_file} on :{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
