from app.services.firewall.analyzer import analyze
from app.services.firewall.parsers.registry import get_parser
from app.services.risk.correlation import AssetCtx, CorrelationEngine, FlowCtx, VulnCtx
from app.services.risk.scoring import RiskInput, score
from app.services.segmentation.engine import ConnectivityEdge, SegmentationEngine, ZonePolicyRule
from tests.test_firewall import FW, ZONES


def flows_from(cfg):
    res = analyze(cfg, ZONES)
    out = []
    for fl in res.flows:
        r = fl.rule
        out.append(
            FlowCtx(
                r.source.any,
                [str(n) for n in r.source.networks],
                r.destination.any,
                [str(n) for n in r.destination.networks],
                [z.name for z in fl.source_zones] if fl.source_zones is not None else None,
                [z.name for z in fl.destination_zones] if fl.destination_zones is not None else None,
                None if r.any_service else [(s.protocol, lo, hi) for s in r.services for lo, hi in (s.ports or [(1, 65535)])],
                reference={"rule_id": r.rule_id},
            )
        )
    return res, out


ASSETS = [
    AssetCtx("w", "dmz-web-01", "172.20.10.10", "External DMZ", "external_dmz", 4, False, [("tcp", 443), ("tcp", 80), ("tcp", 22)]),
    AssetCtx("a", "dmz-app-01", "172.20.20.10", "Application DMZ", "application_dmz", 4, False, [("tcp", 8443)]),
    AssetCtx("d", "int-db-01", "10.20.0.5", "Database", "database", 5, False, [("tcp", 5432)]),
]
VULNS = [
    VulnCtx("v1", "w", "Apache path traversal", "critical", "CVE-2021-41773", 9.8, True, 0.94, 443),
    VulnCtx("v2", "a", "Tomcat default login", "high", None, None, False, None, 8443),
]


def test_segmentation_flags_dmz_to_internal_and_respects_explicit_policy():
    cfg = get_parser("cisco_asa").parse((FW / "cisco-asa.cfg").read_text())
    res = analyze(cfg, ZONES)
    seg = SegmentationEngine(ZONES.zones)
    edges = seg.edges_from_flows("edge-fw01", res.flows)
    found = {(f.check_id, f.source_zone, f.destination_zone) for f in seg.evaluate(edges)}
    assert ("SEG-001", "Application DMZ", "Database") in found
    assert ("SEG-004", "Internet", "Database") in found
    allowed = SegmentationEngine(ZONES.zones, [ZonePolicyRule("Application DMZ", "Database", True, ["tcp/5432"], "app needs db")])
    found2 = {(f.check_id, f.source_zone, f.destination_zone, f.evidence.get("rule_id")) for f in allowed.evaluate(edges)}
    assert ("SEG-001", "Application DMZ", "Database", "DMZ_IN#3") not in found2  # documented exception
    assert ("SEG-006", "Application DMZ", "Database", "DMZ_IN#2") in found2  # broader than the policy allows


def test_unreachable_observation_is_not_treated_as_safe_or_unsafe():
    seg = SegmentationEngine(ZONES.zones)
    e = ConnectivityEdge("External DMZ", "Database", ["tcp/5432"], "observed", "unreachable", "low")
    assert seg.evaluate([e]) == []


def test_attack_path_internet_web_app_db():
    cfg = get_parser("cisco_asa").parse((FW / "cisco-asa.cfg").read_text())
    _, flows = flows_from(cfg)
    eng = CorrelationEngine(ASSETS, VULNS, flows, {z.name: z.zone_type for z in ZONES.zones})
    scenarios = eng.scenarios()
    top = scenarios[0]
    assert top.asset_ids[0] == "w"
    assert "Database" in top.zones and top.severity == "critical"
    assert "v1" in top.vulnerability_finding_ids
    hops = [s["to"] for s in top.path]
    assert hops[0] == "dmz-web-01"
    assert any("dmz-app-01" in p or "int-db-01" in p for p in [top.description, *top.alternate_paths])
    assert all(f["factor"] for f in top.factors)  # explainable


def test_no_scenario_without_exposure_or_vulns():
    eng = CorrelationEngine(ASSETS, [], [], {z.name: z.zone_type for z in ZONES.zones})
    assert eng.scenarios() == []


def test_contextual_score_distinguishes_from_technical_severity():
    cfg = get_parser("cisco_asa").parse((FW / "cisco-asa.cfg").read_text())
    _, flows = flows_from(cfg)
    scores = CorrelationEngine(ASSETS, VULNS, flows, {z.name: z.zone_type for z in ZONES.zones}).contextual_scores()
    assert scores["v1"][0] > scores["v2"][0]
    factors = {f["factor"] for f in scores["v1"][1]}
    assert {"technical_severity", "known_exploited", "internet_exposure", "sensitive_reachability"} <= factors


def test_scoring_bounds_and_compensating_controls():
    hi = score(RiskInput("critical", 10, True, 1.0, "observed", True, ["Database", "Management"], 5, 5, [], "high"))
    assert hi.score == 100 and hi.band == "critical"
    lo = score(RiskInput("high", 7.5, False, None, None, False, [], 3, 0, ["waf", "ips"], "medium"))
    assert lo.score < 30
    assert any(f["factor"] == "compensating_controls" and f["contribution"] < 0 for f in lo.factors)
