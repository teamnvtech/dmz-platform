"""Live configuration collectors: pull a firewall's current configuration over
its management API so imports don't depend on someone exporting a file.

Collectors only *read*. They never change device configuration. Each one uses
the vendor's documented export interface:

* Palo Alto PAN-OS: XML API ``type=keygen`` then ``type=export&category=configuration``
* FortiGate (FortiOS): REST ``/api/v2/monitor/system/config/backup?scope=global`` with an API token
* Check Point: Management API ``login`` + paged ``show-access-rulebase`` (object dictionary) + ``logout``
* Cisco ASA: ASA REST API ``POST /api/cli`` running ``show running-config``
* OPNsense: ``/api/core/backup/download/this`` with an API key and secret
* Generic HTTP(S) (iptables, nftables, pfSense, any device that serves its
  config at a URL): ``GET`` with optional basic authentication

Responses are size-limited, redirects are not followed, and TLS is verified
unless the operator explicitly disables it for that device.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import defusedxml.ElementTree as ET  # noqa: N817
import httpx

from app.core.config import get_settings


class CollectionError(RuntimeError):
    pass


@dataclass
class ConnectionSettings:
    url: str
    username: str = ""
    secret: str = ""
    verify_tls: bool = True
    method: str = "auto"  # auto (vendor API) or http (plain GET of a config URL)
    options: dict[str, Any] | None = None
    timeout: float = 30.0

    @property
    def base(self) -> str:
        return self.url.rstrip("/")

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""


def validate_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise CollectionError("Connection URL must be http(s)://host[:port][/path]")
    if parts.username or parts.password:
        raise CollectionError("Put credentials in the username/secret fields, not in the URL")


def _check(r: httpx.Response, what: str) -> httpx.Response:
    if r.status_code in (401, 403):
        raise CollectionError(f"{what}: authentication failed (HTTP {r.status_code})")
    if r.is_redirect:
        raise CollectionError(f"{what}: unexpected redirect to {r.headers.get('location', '?')} (not followed)")
    if r.status_code >= 400:
        raise CollectionError(f"{what}: HTTP {r.status_code}")
    if len(r.content) > get_settings().max_upload_bytes:
        raise CollectionError(f"{what}: response exceeds the configuration size limit")
    return r


def collect_http(c: httpx.Client, s: ConnectionSettings) -> tuple[str, bytes]:
    auth = (s.username, s.secret) if s.username else None
    r = _check(c.get(s.url, auth=auth), "GET configuration")
    return urlsplit(s.url).path.rsplit("/", 1)[-1] or "config", r.content


def collect_paloalto(c: httpx.Client, s: ConnectionSettings) -> tuple[str, bytes]:
    if s.username:
        r = _check(c.post(f"{s.base}/api/", data={"type": "keygen", "user": s.username, "password": s.secret}), "PAN-OS keygen")
        root = ET.fromstring(r.content)
        key = root.findtext("./result/key")
        if root.get("status") != "success" or not key:
            raise CollectionError("PAN-OS keygen: authentication failed")
    else:
        key = s.secret  # an API key supplied directly
    r = _check(c.get(f"{s.base}/api/", params={"type": "export", "category": "configuration"}, headers={"X-PAN-KEY": key}), "PAN-OS export")
    return "running-config.xml", r.content


def collect_fortigate(c: httpx.Client, s: ConnectionSettings) -> tuple[str, bytes]:
    r = _check(
        c.get(f"{s.base}/api/v2/monitor/system/config/backup", params={"scope": "global"}, headers={"Authorization": f"Bearer {s.secret}"}),
        "FortiOS backup",
    )
    return "fortigate.conf", r.content


def collect_checkpoint(c: httpx.Client, s: ConnectionSettings) -> tuple[str, bytes]:
    layer = (s.options or {}).get("layer", "Network")
    r = _check(c.post(f"{s.base}/web_api/login", json={"user": s.username, "password": s.secret, "read-only": True}), "Check Point login")
    sid = r.json().get("sid")
    if not sid:
        raise CollectionError("Check Point login: no session id returned")
    h = {"X-chkp-sid": sid}
    try:
        rulebase: list[Any] = []
        objects: dict[str, dict[str, Any]] = {}
        offset = 0
        while True:
            body = {"name": layer, "details-level": "standard", "use-object-dictionary": True, "limit": 500, "offset": offset}
            page = _check(c.post(f"{s.base}/web_api/show-access-rulebase", json=body, headers=h), "Check Point rulebase").json()
            rulebase.extend(page.get("rulebase", []))
            for o in page.get("objects-dictionary", []):
                objects[o.get("uid", str(len(objects)))] = o
            total, to = page.get("total", 0), page.get("to", 0)
            if not to or to >= total:
                break
            offset = to
    finally:
        try:
            c.post(f"{s.base}/web_api/logout", json={}, headers=h)
        except httpx.HTTPError:
            pass
    doc = {"name": layer, "rulebase": rulebase, "objects-dictionary": list(objects.values())}
    return f"checkpoint-{layer}.json", json.dumps(doc).encode()


def collect_cisco_asa(c: httpx.Client, s: ConnectionSettings) -> tuple[str, bytes]:
    r = _check(
        c.post(
            f"{s.base}/api/cli",
            json={"commands": ["show running-config"]},
            auth=(s.username, s.secret),
            headers={"User-Agent": "REST API Agent"},
        ),
        "ASA REST API",
    )
    resp = r.json().get("response")
    if not resp or not isinstance(resp, list):
        raise CollectionError("ASA REST API: unexpected response")
    return "running-config.cfg", str(resp[0]).encode()


def collect_opnsense(c: httpx.Client, s: ConnectionSettings) -> tuple[str, bytes]:
    r = _check(c.get(f"{s.base}/api/core/backup/download/this", auth=(s.username, s.secret)), "OPNsense backup")
    return "config.xml", r.content


VENDOR_COLLECTORS: dict[str, Callable[[httpx.Client, ConnectionSettings], tuple[str, bytes]]] = {
    "paloalto": collect_paloalto,
    "fortigate": collect_fortigate,
    "checkpoint": collect_checkpoint,
    "cisco_asa": collect_cisco_asa,
    "opnsense": collect_opnsense,
}

# Vendors without a standard read API are collected from a URL that serves the
# configuration (for example a hardened agent printing ``iptables-save``).
HTTP_ONLY = {"iptables", "nftables", "pfsense"}


def methods_for(vendor: str) -> list[str]:
    return (["auto"] if vendor in VENDOR_COLLECTORS else []) + ["http"]


class _PinnedTransport(httpx.BaseTransport):
    """Connects to the address that passed the scope check instead of resolving
    the hostname again (DNS rebinding), keeps the hostname for the Host header
    and TLS (SNI and certificate verification), and stops reading a response
    once it exceeds the configuration size limit."""

    def __init__(self, ip: str | None, inner: httpx.BaseTransport, limit: int) -> None:
        self.ip, self.inner, self.limit = ip, inner, limit

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if self.ip:
            if request.url.scheme == "https":
                request.extensions = {**request.extensions, "sni_hostname": request.url.host}
            request.url = request.url.copy_with(host=self.ip)
        resp = self.inner.handle_request(request)
        body = bytearray()
        try:
            for chunk in resp.stream:  # type: ignore[union-attr]
                body += chunk
                if len(body) > self.limit:
                    raise CollectionError("response exceeds the configuration size limit")
        finally:
            resp.close()
        return httpx.Response(resp.status_code, headers=resp.headers, content=bytes(body), extensions=resp.extensions)

    def close(self) -> None:
        self.inner.close()


def collect(
    vendor: str, s: ConnectionSettings, transport: httpx.BaseTransport | None = None, pinned_ip: str | None = None
) -> tuple[str, bytes]:
    validate_url(s.url)
    fn = collect_http if s.method == "http" or vendor not in VENDOR_COLLECTORS else VENDOR_COLLECTORS[vendor]
    inner = transport or httpx.HTTPTransport(verify=s.verify_tls)
    pinned = _PinnedTransport(pinned_ip, inner, get_settings().max_upload_bytes)
    try:
        with httpx.Client(timeout=s.timeout, follow_redirects=False, transport=pinned, trust_env=False) as c:
            return fn(c, s)
    except httpx.HTTPError as exc:
        raise CollectionError(f"Connection to {s.host} failed: {exc.__class__.__name__}") from exc
    except (ValueError, ET.ParseError) as exc:
        raise CollectionError(f"Unexpected response from {s.host}: {exc}") from exc
