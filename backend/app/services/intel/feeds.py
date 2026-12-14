"""Vulnerability intelligence: NVD CVE API 2.0, CISA KEV and FIRST EPSS.

Parsing is separated from fetching so feeds can be imported offline
(air-gapped deployments upload the same JSON/CSV files)."""

from __future__ import annotations

import csv
import io
import logging
import time
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

import httpx

from app.core.config import get_settings

log = logging.getLogger(__name__)
USER_AGENT = "nvtech-dmz-platform/0.1 (+https://github.com/teamnvtech/dmz-platform)"


@dataclass
class CveRecord:
    cve_id: str
    title: str = ""
    description: str = ""
    cvss_score: float | None = None
    cvss_vector: str = ""
    cvss_severity: str | None = None
    cwe_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published_at: datetime | None = None


@dataclass
class KevRecord:
    cve_id: str
    name: str
    due_date: date | None
    required_action: str
    ransomware: bool


def _parse_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_nvd(payload: dict[str, Any]) -> list[CveRecord]:
    out = []
    for item in payload.get("vulnerabilities", []):
        c = item.get("cve", {})
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        metrics = c.get("metrics", {})
        score = vector = sev = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            ms = metrics.get(key) or []
            primary = next((m for m in ms if m.get("type") == "Primary"), ms[0] if ms else None)
            if primary:
                data = primary.get("cvssData", {})
                score = data.get("baseScore")
                vector = data.get("vectorString", "")
                sev = (data.get("baseSeverity") or primary.get("baseSeverity") or "").lower() or None
                break
        cwes = sorted(
            {d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d.get("value", "").startswith("CWE-")}
        )
        out.append(
            CveRecord(
                cve_id=c.get("id", ""),
                title=desc.split(". ")[0][:300],
                description=desc,
                cvss_score=score,
                cvss_vector=vector or "",
                cvss_severity=sev if sev != "none" else "info",
                cwe_ids=cwes,
                references=[r["url"] for r in c.get("references", [])][:20],
                published_at=_parse_dt(c.get("published")),
            )
        )
    return out


def parse_kev(payload: dict[str, Any]) -> list[KevRecord]:
    out = []
    for v in payload.get("vulnerabilities", []):
        due = v.get("dueDate")
        out.append(
            KevRecord(
                cve_id=v["cveID"],
                name=v.get("vulnerabilityName", ""),
                due_date=date.fromisoformat(due) if due else None,
                required_action=v.get("requiredAction", ""),
                ransomware=v.get("knownRansomwareCampaignUse", "").lower() == "known",
            )
        )
    return out


EPSS_MAX_UNCOMPRESSED = 512 * 1024 * 1024  # the full daily EPSS CSV is ~10 MB


def _gunzip_limited(data: bytes, limit: int = EPSS_MAX_UNCOMPRESSED) -> bytes:
    """Decompress gzip without letting a small file expand into gigabytes."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(data, limit + 1)
    except zlib.error as exc:
        raise ValueError(f"not a valid gzip file ({exc})") from exc
    if len(out) > limit or d.unconsumed_tail:
        raise ValueError(f"decompressed file exceeds {limit // (1024 * 1024)} MB")
    return out


def parse_epss_csv(data: bytes) -> Iterator[tuple[str, float, float]]:
    if data[:2] == b"\x1f\x8b":
        data = _gunzip_limited(data)
    text = io.StringIO(data.decode())
    rows = (line for line in text if not line.startswith("#"))
    for row in csv.DictReader(rows):
        yield row["cve"], float(row["epss"]), float(row["percentile"])


def cpe22_to_23(cpe: str) -> str:
    """Nmap reports CPE 2.2 URIs (cpe:/a:vendor:product:version)."""
    if cpe.startswith("cpe:2.3:"):
        return cpe
    parts = cpe.removeprefix("cpe:/").split(":")
    parts += ["*"] * (11 - len(parts))
    return "cpe:2.3:" + ":".join(p or "*" for p in parts[:11])


class IntelClient:
    def __init__(self, client: httpx.Client | None = None) -> None:
        s = get_settings()
        if s.offline_mode:
            raise RuntimeError("Offline mode is enabled; import intelligence files instead")
        self.s = s
        self.http = client or httpx.Client(timeout=60, headers={"User-Agent": USER_AGENT}, follow_redirects=False)
        self._last_nvd = 0.0

    def _nvd_get(self, params: dict[str, Any]) -> dict[str, Any]:
        delay = 0.7 if self.s.nvd_api_key else 6.5  # NVD public rate limits
        wait = self._last_nvd + delay - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        headers = {"apiKey": self.s.nvd_api_key.get_secret_value()} if self.s.nvd_api_key else {}
        # NVD flags such as isVulnerable take no value, so build the query manually.
        from urllib.parse import quote

        query = "&".join(k if v is None else f"{k}={quote(str(v), safe='')}" for k, v in params.items())
        r = self.http.get(f"{self.s.nvd_api_url}?{query}", headers=headers)
        self._last_nvd = time.monotonic()
        r.raise_for_status()
        return r.json()

    def cves_by_id(self, cve_ids: Iterable[str]) -> list[CveRecord]:
        out = []
        for cid in cve_ids:
            out += parse_nvd(self._nvd_get({"cveId": cid}))
        return out

    def cves_for_cpe(self, cpe: str, limit: int = 200) -> list[CveRecord]:
        payload = self._nvd_get({"cpeName": cpe22_to_23(cpe), "isVulnerable": None, "resultsPerPage": limit})
        return parse_nvd(payload)

    def kev(self) -> list[KevRecord]:
        r = self.http.get(self.s.kev_url)
        r.raise_for_status()
        return parse_kev(r.json())

    def epss(self, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
        out: dict[str, tuple[float, float]] = {}
        for i in range(0, len(cve_ids), 80):
            batch = cve_ids[i : i + 80]
            r = self.http.get(self.s.epss_api_url, params={"cve": ",".join(batch)})
            r.raise_for_status()
            for d in r.json().get("data", []):
                out[d["cve"]] = (float(d["epss"]), float(d["percentile"]))
        return out
