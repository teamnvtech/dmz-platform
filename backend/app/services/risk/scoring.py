"""Explainable contextual risk model (blueprint 5.3).

The score (0-100) is a prioritisation aid. It is NOT a probability of
exploitation, and every contribution is listed so analysts can audit it."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_BASE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
CONFIDENCE_MULT = {"high": 1.0, "medium": 0.9, "low": 0.75, "uncertain": 0.6}

DISCLAIMER = "Contextual risk scores rank findings for remediation. They are not validated probabilities of exploitation."


@dataclass
class RiskWeights:
    technical: float = 35.0
    kev: float = 15.0
    epss: float = 15.0
    internet_observed: float = 15.0
    internet_configured: float = 10.0
    sensitive_reach: float = 15.0
    criticality: float = 10.0
    segmentation: float = 5.0
    compensating: float = 10.0


@dataclass
class RiskInput:
    severity: str = "medium"
    cvss: float | None = None
    kev: bool = False
    epss: float | None = None
    internet_exposure: str | None = None  # observed / configured / inferred / None
    exposed_service_affected: bool = False
    sensitive_zones_reachable: list[str] = field(default_factory=list)
    asset_criticality: int = 3
    segmentation_weaknesses: int = 0
    compensating_controls: list[str] = field(default_factory=list)
    confidence: str = "medium"


@dataclass
class RiskScore:
    score: float
    factors: list[dict[str, Any]]
    band: str


def score(inp: RiskInput, w: RiskWeights | None = None) -> RiskScore:
    w = w or RiskWeights()
    factors: list[dict[str, Any]] = []

    def add(name: str, value: Any, contribution: float, note: str) -> None:
        factors.append({"factor": name, "value": value, "contribution": round(contribution, 2), "note": note})

    tech = inp.cvss if inp.cvss is not None else SEVERITY_BASE.get(inp.severity, 5.0)
    add("technical_severity", tech, tech / 10 * w.technical, "CVSS base score" if inp.cvss is not None else f"severity '{inp.severity}'")
    if inp.kev:
        add("known_exploited", True, w.kev, "Listed in CISA Known Exploited Vulnerabilities")
    if inp.epss is not None:
        add("exploit_prediction", inp.epss, inp.epss * w.epss, "FIRST EPSS probability (next 30 days)")
    if inp.internet_exposure:
        base = w.internet_observed if inp.internet_exposure == "observed" else w.internet_configured
        mult = 1.0 if inp.exposed_service_affected else 0.5
        add(
            "internet_exposure",
            inp.internet_exposure,
            base * mult,
            (
                "affected service is internet-reachable"
                if inp.exposed_service_affected
                else "asset is internet-reachable; affected service exposure not confirmed"
            )
            + f" ({inp.internet_exposure} evidence)",
        )
    if inp.sensitive_zones_reachable:
        add(
            "sensitive_reachability",
            inp.sensitive_zones_reachable,
            min(w.sensitive_reach, w.sensitive_reach * 0.6 * len(inp.sensitive_zones_reachable)),
            "asset can reach sensitive zones",
        )
    crit = max(1, min(5, inp.asset_criticality))
    add("asset_criticality", crit, (crit - 1) / 4 * w.criticality, "business criticality 1-5")
    if inp.segmentation_weaknesses:
        add(
            "segmentation_weakness",
            inp.segmentation_weaknesses,
            min(w.segmentation, w.segmentation * 0.5 * inp.segmentation_weaknesses),
            "related firewall/segmentation findings",
        )
    if inp.compensating_controls:
        add(
            "compensating_controls",
            inp.compensating_controls,
            -min(w.compensating, 5 * len(inp.compensating_controls)),
            "documented compensating controls",
        )
    raw = max(0.0, sum(f["contribution"] for f in factors))
    mult = CONFIDENCE_MULT.get(inp.confidence, 0.9)
    final = round(min(100.0, raw * mult), 1)
    factors.append({"factor": "evidence_confidence", "value": inp.confidence, "contribution": 0, "note": f"score multiplied by {mult}"})
    band = "critical" if final >= 75 else "high" if final >= 55 else "medium" if final >= 30 else "low"
    return RiskScore(final, factors, band)
