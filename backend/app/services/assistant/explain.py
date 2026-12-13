"""Optional AI security assistant (blueprint Part 8).

The deterministic layer always runs: it assembles the evidence behind a
finding and produces a templated explanation that cites finding IDs. An LLM
is used only if an administrator configured one (DMZ_ASSISTANT_LLM_URL), and
then only to rephrase the evidence bundle; it is instructed not to add facts.
The assistant never starts scans or changes configuration."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    Asset,
    ComplianceControl,
    ComplianceFramework,
    FindingControlMapping,
    FindingRelationship,
    SecurityFinding,
    Vulnerability,
)
from app.services.findings import CLOSED

SYSTEM_PROMPT = (
    "You explain security assessment results. Use ONLY the JSON evidence provided. Do not add vulnerabilities, "
    "firewall rules, connections or facts that are not in the evidence. Distinguish observed facts (evidence_type "
    "'observed') from configured and inferred ones. Cite finding IDs in square brackets. Never suggest running "
    "commands automatically."
)


def evidence_bundle(db: Session, f: SecurityFinding) -> dict[str, Any]:
    v = db.get(Vulnerability, f.vulnerability_id) if f.vulnerability_id else None
    a = db.get(Asset, f.asset_id) if f.asset_id else None
    related = [
        db.get(SecurityFinding, r.related_finding_id)
        for r in db.scalars(select(FindingRelationship).where(FindingRelationship.finding_id == f.id))
    ]
    controls = db.execute(
        select(ComplianceFramework.name, ComplianceControl.control_id, ComplianceControl.title)
        .join(ComplianceControl, ComplianceControl.framework_id == ComplianceFramework.id)
        .join(FindingControlMapping, FindingControlMapping.control_id == ComplianceControl.id)
        .where(FindingControlMapping.finding_id == f.id)
    ).all()
    return {
        "finding": {
            "id": str(f.id),
            "type": f.finding_type.value,
            "check_id": f.check_id,
            "title": f.title,
            "technical_severity": f.severity.value,
            "contextual_risk_score": f.contextual_risk_score,
            "confidence": f.confidence,
            "status": f.status.value,
            "description": f.description,
            "remediation": f.remediation,
        },
        "risk_factors": f.risk_factors,
        "evidence": f.evidence,
        "asset": {
            "id": str(a.id),
            "name": a.hostname or a.ip_address,
            "ip": a.ip_address,
            "criticality": a.business_criticality,
            "internet_exposed_flag": a.internet_exposed,
        }
        if a
        else None,
        "vulnerability": {
            "cve": v.cve_id,
            "cvss": v.cvss_score,
            "epss": v.epss_score,
            "kev": v.kev_status,
            "description": v.description[:1500],
        }
        if v
        else None,
        "related_findings": [
            {"id": str(r.id), "title": r.title, "severity": r.severity.value, "type": r.finding_type.value} for r in related if r
        ],
        "controls": [{"framework": c[0], "control": c[1], "title": c[2]} for c in controls],
    }


def templated(b: dict[str, Any]) -> str:
    f = b["finding"]
    parts = [
        f"[{f['id']}] {f['title']} is rated {f['technical_severity']} technical severity"
        + (f" with a contextual risk score of {f['contextual_risk_score']}/100" if f["contextual_risk_score"] is not None else "")
        + f" (evidence confidence: {f['confidence']})."
    ]
    if b["risk_factors"]:
        top = sorted([x for x in b["risk_factors"] if x["contribution"]], key=lambda x: -abs(x["contribution"]))[:5]
        parts.append(
            "Main contributing factors: "
            + "; ".join(f"{x['factor'].replace('_', ' ')} ({x['note']}, +{x['contribution']})" for x in top)
            + "."
        )
    path = (b["evidence"] or {}).get("path")
    if path:
        hops = [
            f"{s['from']} -> {s['to']} on ports {s['ports'] or 'any'} ({s['evidence_type']}, rule {s['reference'].get('rule_id', 'n/a')})"
            for s in path
        ]
        parts.append("Attack path: " + " | ".join(hops) + ".")
        parts.append("Configured hops show what firewall policy permits; they are not proof that a connection works.")
    if b["related_findings"]:
        parts.append("Related findings: " + ", ".join(f"[{r['id']}] {r['title']}" for r in b["related_findings"][:8]) + ".")
    if f["remediation"]:
        parts.append("Recommended remediation: " + f["remediation"].replace("\n", " "))
    return " ".join(parts)


def explain(db: Session, f: SecurityFinding, use_llm: bool = False) -> dict[str, Any]:
    b = evidence_bundle(db, f)
    out: dict[str, Any] = {"finding_id": str(f.id), "explanation": templated(b), "evidence": b, "llm_used": False}
    s = get_settings()
    if use_llm and s.assistant_llm_url and s.assistant_llm_model:
        headers = {"Authorization": f"Bearer {s.assistant_llm_api_key.get_secret_value()}"} if s.assistant_llm_api_key else {}
        r = httpx.post(
            s.assistant_llm_url,
            headers=headers,
            timeout=60,
            json={
                "model": s.assistant_llm_model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": "Explain this finding for a security engineer.\n" + json.dumps(b, default=str)},
                ],
            },
        )
        r.raise_for_status()
        out["llm_explanation"] = r.json()["choices"][0]["message"]["content"]
        out["llm_used"] = True
    return out


def answer(db: Session, env_ids: list[uuid.UUID], question: str) -> dict[str, Any]:
    """Evidence-grounded Q&A: resolves assets/CVEs named in the question and returns their findings."""
    names = re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]{2,}", question)
    cves = [c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,}", question, re.I)]
    assets = (
        list(
            db.scalars(
                select(Asset).where(
                    Asset.environment_id.in_(env_ids),
                    or_(Asset.hostname.in_(names), Asset.ip_address.in_(names), *[Asset.hostname.ilike(n) for n in names]),
                )
            )
        )
        if names
        else []
    )
    stmt = select(SecurityFinding).where(SecurityFinding.environment_id.in_(env_ids), SecurityFinding.status.not_in(CLOSED))
    conds = []
    if assets:
        conds.append(SecurityFinding.asset_id.in_([a.id for a in assets]))
    if cves:
        conds.append(SecurityFinding.check_id.in_(cves))
    if not conds:
        return {
            "answer": "I could not match an asset name, IP address or CVE in the question to assessment data. "
            "Name an asset (hostname or IP) or a CVE ID.",
            "findings": [],
        }
    fs = sorted(db.scalars(stmt.where(or_(*conds))), key=lambda f: -(f.contextual_risk_score or 0))
    if not fs:
        return {"answer": "No open findings match the assets or CVEs in the question.", "findings": []}
    top = fs[0]
    return {
        "answer": templated(evidence_bundle(db, top)),
        "findings": [
            {"id": str(f.id), "title": f.title, "severity": f.severity.value, "contextual_risk_score": f.contextual_risk_score}
            for f in fs[:20]
        ],
    }
