"""Report rendering: JSON, CSV, HTML (Jinja2, autoescaped) and PDF (ReportLab)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

REPORT_TYPES = {
    "executive": "Executive Security Posture Report",
    "vulnerability": "Technical Vulnerability Assessment",
    "firewall": "Firewall Security Assessment",
    "segmentation": "Network Segmentation Assessment",
    "inventory": "DMZ Asset Inventory",
    "exposure": "Risk Exposure Assessment",
    "compliance": "NIST Control Mapping Report",
    "remediation": "Remediation Tracking Report",
}
FORMATS = {"pdf": "application/pdf", "html": "text/html", "csv": "text/csv", "json": "application/json"}
SEV_COLORS = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#64748b"}

_env = Environment(loader=FileSystemLoader(Path(__file__).with_name("templates")), autoescape=select_autoescape(["html"]))


def render(data: dict[str, Any], fmt: str) -> bytes:
    if fmt == "json":
        return json.dumps(data, indent=2, default=str).encode()
    if fmt == "csv":
        return _csv(data)
    if fmt == "html":
        return _env.get_template("report.html").render(d=data, sev_colors=SEV_COLORS).encode()
    if fmt == "pdf":
        return _pdf(data)
    raise ValueError(f"unsupported format {fmt}")


def _csv_safe(v: Any) -> str:
    s = "" if v is None else (", ".join(map(str, v)) if isinstance(v, list) else str(v))
    return "'" + s if s[:1] in {"=", "+", "-", "@", "\t", "\r"} else s  # CSV formula injection guard


def _csv(data: dict[str, Any]) -> bytes:
    rt = data["report_type"]
    if rt == "inventory":
        rows, cols = (
            data["assets"],
            [
                "id",
                "hostname",
                "ip_address",
                "asset_type",
                "zone",
                "internet_exposed",
                "business_criticality",
                "lifecycle_status",
                "open_findings",
                "last_seen_at",
            ],
        )
    elif rt == "remediation":
        rows, cols = (
            data["remediation_tasks"],
            ["finding_id", "finding_title", "severity", "assigned_to", "status", "due_date", "remediation_description", "completed_at"],
        )
    elif rt == "compliance":
        rows, cols = (
            data["control_mappings"],
            ["framework", "control_id", "control_title", "finding_id", "finding_title", "assessment_status", "mapping_rationale"],
        )
    elif rt == "exposure":
        rows, cols = data["scenarios"], ["id", "title", "severity", "contextual_risk_score", "confidence", "status"]
    else:
        rows, cols = (
            data["findings"],
            [
                "id",
                "finding_type",
                "check_id",
                "title",
                "severity",
                "contextual_risk_score",
                "confidence",
                "status",
                "asset",
                "cve",
                "first_detected_at",
                "last_detected_at",
                "remediation",
            ],
        )
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([_csv_safe(r.get(c)) for c in cols])
    return buf.getvalue().encode()


def _pdf(data: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=data["title"],
        author="NV Tech DMZ Platform",
    )
    ss = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=ss["BodyText"], fontSize=8, leading=10)
    story: list[Any] = [
        Paragraph(data["title"], ss["Title"]),
        Paragraph(f"Environment: {_e(data['environment'])} &nbsp;|&nbsp; Generated: {_e(data['generated_at'])}", ss["Normal"]),
        Spacer(1, 6 * mm),
    ]

    def table(rows: list[list[Any]], widths: list[float] | None = None) -> Table:
        t = Table([[Paragraph(_e(str(c)), small) for c in r] for r in rows], colWidths=widths, repeatRows=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        return t

    def h(text: str) -> None:
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph(text, ss["Heading2"]))

    h("Assessment scope")
    story.append(Paragraph(_e(data["scope"]["description"]), ss["BodyText"]))
    story.append(Paragraph(f"Assessment period: {_e(data['scope']['period'])}", ss["BodyText"]))
    h("Summary")
    s = data["summary"]
    story.append(table([["Metric", "Value"]] + [[k.replace("_", " ").capitalize(), v] for k, v in s.items()], [80 * mm, 90 * mm]))
    if data.get("management_summary"):
        h("Management summary")
        for p in data["management_summary"]:
            story.append(Paragraph(_e(p), ss["BodyText"]))
    if data.get("scenarios"):
        h("Correlated exposure scenarios")
        story.append(
            table(
                [["Scenario", "Severity", "Score", "Confidence"]]
                + [[x["title"], x["severity"], x["contextual_risk_score"], x["confidence"]] for x in data["scenarios"][:25]],
                [100 * mm, 22 * mm, 18 * mm, 30 * mm],
            )
        )
    if data.get("findings"):
        h("Findings")
        story.append(
            table(
                [["Severity", "Title", "Asset / device", "Status"]]
                + [[f["severity"], f["title"], f.get("asset") or f.get("device") or "", f["status"]] for f in data["findings"][:300]],
                [20 * mm, 95 * mm, 35 * mm, 20 * mm],
            )
        )
    if data.get("assets") and data["report_type"] == "inventory":
        h("Assets")
        story.append(
            table(
                [["Hostname", "IP", "Zone", "Exposed", "Criticality", "Open findings"]]
                + [
                    [a["hostname"], a["ip_address"], a["zone"], a["internet_exposed"], a["business_criticality"], a["open_findings"]]
                    for a in data["assets"]
                ]
            )
        )
    if data.get("control_mappings"):
        h("Control mappings")
        story.append(
            table(
                [["Framework", "Control", "Finding", "Status"]]
                + [
                    [m["framework"], f"{m['control_id']} {m['control_title']}", m["finding_title"], m["assessment_status"]]
                    for m in data["control_mappings"][:300]
                ],
                [35 * mm, 60 * mm, 55 * mm, 20 * mm],
            )
        )
    if data.get("remediation_tasks"):
        h("Remediation tasks")
        story.append(
            table(
                [["Finding", "Assignee", "Status", "Due"]]
                + [[t["finding_title"], t["assigned_to"] or "", t["status"], t["due_date"] or ""] for t in data["remediation_tasks"]]
            )
        )
    if data.get("recommendations"):
        h("Prioritized remediation recommendations")
        for i, r in enumerate(data["recommendations"], 1):
            story.append(Paragraph(f"{i}. {_e(r)}", ss["BodyText"]))
    story.append(PageBreak())
    h("Limitations and missing evidence")
    for lim in data["limitations"]:
        story.append(Paragraph(f"• {_e(lim)}", ss["BodyText"]))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(_e(data["disclaimer"]), small))
    doc.build(story)
    return buf.getvalue()


def _e(s: Any) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
