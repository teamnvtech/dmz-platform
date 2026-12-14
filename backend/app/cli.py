"""dmzctl: administration and offline analysis.

`dmzctl analyze <config>` runs the firewall/segmentation engine on a single
configuration file without a database, which makes it usable in CI pipelines
for firewall-as-code reviews."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path


def _analyze(args: argparse.Namespace) -> int:
    from app.services.firewall.analyzer import analyze
    from app.services.firewall.parsers.registry import detect_vendor, get_parser
    from app.services.firewall.zones import ZoneContext, ZoneRef
    from app.services.segmentation.engine import SegmentationEngine

    text = Path(args.config).read_text(encoding="utf-8", errors="replace")
    vendor = args.vendor or detect_vendor(text)
    if not vendor:
        print("Could not detect the vendor; pass --vendor", file=sys.stderr)
        return 2
    zones = []
    if args.zones:
        for z in json.loads(Path(args.zones).read_text())["zones"]:
            zones.append(ZoneRef(name=z["name"], zone_type=z["zone_type"], cidrs=z.get("cidrs", []), aliases=z.get("aliases", [])))
    cfg = get_parser(vendor).parse(text)
    res = analyze(cfg, ZoneContext(zones))
    seg = SegmentationEngine(zones).evaluate(SegmentationEngine(zones).edges_from_flows(cfg.hostname or vendor, res.flows)) if zones else []
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(res.findings, key=lambda f: order[f.severity])
    if args.format == "sarif":
        print(json.dumps(_sarif(args.config, vendor, findings, seg), indent=2))
    elif args.format == "json":
        print(
            json.dumps(
                {
                    "vendor": vendor,
                    "hostname": cfg.hostname,
                    "stats": res.stats,
                    "warnings": cfg.warnings,
                    "findings": [
                        {
                            "check_id": f.check_id,
                            "severity": f.severity,
                            "title": f.title,
                            "confidence": f.confidence,
                            **f.evidence(cfg.hostname),
                            "remediation": f.remediation,
                        }
                        for f in findings
                    ],
                    "segmentation": [
                        {
                            "check_id": s.check_id,
                            "severity": s.severity,
                            "title": s.title,
                            "explanation": s.explanation,
                            "evidence": s.evidence,
                        }
                        for s in seg
                    ],
                },
                indent=2,
                default=str,
            )
        )
    else:
        print(f"{vendor} {cfg.hostname}: {res.stats['rules']} rules, {len(findings)} findings, {len(seg)} segmentation findings")
        for w in cfg.warnings:
            print(f"  warning: {w}")
        for f in findings:
            if order[f.severity] <= order[args.min_severity]:
                print(f"  [{f.severity.upper():8}] {f.check_id} {f.title}\n             {f.explanation}")
        for s in seg:
            if order[s.severity] <= order[args.min_severity]:
                print(f"  [{s.severity.upper():8}] {s.check_id} {s.title}")
    worst = min([order[f.severity] for f in findings] + [order[s.severity] for s in seg] + [4])
    return 1 if worst <= order[args.fail_on] else 0


def _sarif(path: str, vendor: str, findings: list, seg: list) -> dict:
    """SARIF 2.1.0 for GitHub code scanning and other SARIF viewers. Firewall
    findings point at the configuration file (rule IDs are in the message;
    parsers do not track line numbers)."""
    import hashlib
    from importlib.metadata import PackageNotFoundError, version

    try:
        tool_version = version("nvtech-dmz-platform")
    except PackageNotFoundError:
        tool_version = "dev"

    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules: dict[str, dict] = {}
    results = []
    items = [(f.check_id, f.severity, f.title, f"{f.title}. {f.explanation}", f.remediation) for f in findings]
    items += [(s.check_id, s.severity, s.title, f"{s.title}. {s.explanation}", "") for s in seg]
    for check_id, severity, title, text, fix in items:
        rules.setdefault(check_id, {"id": check_id, "shortDescription": {"text": check_id}, "help": {"text": fix or title}})
        results.append(
            {
                "ruleId": check_id,
                "level": level.get(severity, "warning"),
                "message": {"text": text},
                "properties": {"severity": severity, "vendor": vendor},
                "partialFingerprints": {"dmzFinding/v1": hashlib.sha256(f"{check_id}|{title}".encode()).hexdigest()[:32]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": 1}}}],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dmzctl",
                        "version": tool_version,
                        "informationUri": "https://github.com/teamnvtech/dmz-platform",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _create_admin(args: argparse.Namespace) -> int:
    from app.core.db import SessionLocal
    from app.services.seed import create_admin, seed_compliance

    pw = getpass.getpass("Password (min 12 chars): ")
    if len(pw) < 12:
        print("Password too short", file=sys.stderr)
        return 2
    with SessionLocal() as db:
        seed_compliance(db)
        create_admin(db, args.email, pw, args.org_name, args.org_slug)
        db.commit()
    print(f"Created super administrator {args.email}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dmzctl", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyze a firewall configuration offline")
    a.add_argument("config")
    a.add_argument("--vendor")
    a.add_argument("--zones", help="zones JSON (see samples/firewalls/zones.json)")
    a.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    a.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"], default="low")
    a.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info"],
        default="critical",
        help="exit 1 if any finding at or above this severity (for CI)",
    )
    c = sub.add_parser("create-admin", help="create a super administrator")
    c.add_argument("email")
    c.add_argument("--org-name", default="Default Organization")
    c.add_argument("--org-slug", default="default")
    sub.add_parser("gen-key", help="generate a DMZ_ENCRYPTION_KEY")
    sub.add_parser("seed", help="seed compliance catalog")
    args = ap.parse_args(argv)
    if args.cmd == "analyze":
        return _analyze(args)
    if args.cmd == "create-admin":
        return _create_admin(args)
    if args.cmd == "gen-key":
        from app.core.crypto import generate_key

        print(generate_key())
        return 0
    if args.cmd == "seed":
        from app.core.db import SessionLocal
        from app.services.seed import seed_compliance

        with SessionLocal() as db:
            seed_compliance(db)
            db.commit()
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
