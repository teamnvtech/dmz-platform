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


def _flat_estate(n: int) -> tuple[list[AssetCtx], list[VulnCtx], dict[str, str]]:
    zones = {"Internet": "internet", "DMZ": "external_dmz", "App": "application_dmz", "LAN": "corporate", "DB": "database"}
    names = ["DMZ", "App", "LAN", "DB"]
    assets, vulns = [], []
    for i in range(n):
        z = names[i % 4]
        assets.append(AssetCtx(str(i), f"h{i}", f"10.{i % 4}.{i // 256}.{i % 256}", z, zones[z], 3, z == "DMZ", [("tcp", 443)]))
        vulns.append(VulnCtx(f"v{i}", str(i), "x", "high", port=443))
    return assets, vulns, zones


def test_any_to_any_rule_does_not_explode():
    """Regression: exhaustive path enumeration took 49 s at 40 assets and never
    finished at 80 with a single any-to-any rule."""
    import time

    assets, vulns, zones = _flat_estate(400)
    flows = [FlowCtx(True, [], True, [], None, None, None)]
    for hubs in (False, True):
        t = time.monotonic()
        eng = CorrelationEngine(assets, vulns, flows, zones, flow_hubs=hubs)
        scen = eng.scenarios()
        assert time.monotonic() - t < 20
        assert len(scen) == 400  # any-to-any makes every asset an internet entry; one scenario each
        assert all(len(s.path) <= eng.max_depth + 1 for s in scen)


def test_same_zone_pivot_is_inferred():
    zones = {"Internet": "internet", "DMZ": "external_dmz", "DB": "database"}
    assets = [
        AssetCtx("e", "edge", "10.0.0.1", "DMZ", "external_dmz", 3, True, [("tcp", 443)]),
        AssetCtx("p", "pivot", "10.0.0.2", "DMZ", "external_dmz", 3, False, [("tcp", 22)]),
    ]
    vulns = [VulnCtx("v1", "e", "rce", "critical", port=443), VulnCtx("v2", "p", "ssh", "high", port=22)]
    # Only the pivot host may talk to the database.
    flows = [FlowCtx(False, ["10.0.0.2/32"], False, ["10.9.0.0/24"], None, ["DB"], [("tcp", 5432, 5432)])]
    eng = CorrelationEngine(assets, vulns, flows, zones)
    paths = eng.attack_paths()
    assert ["internet", "asset:e", "asset:p", "zone:DB"] in paths
    assert eng._best_edge("asset:e", "asset:p")["evidence_type"] == "inferred"
    assert CorrelationEngine(assets, vulns, flows, zones, model_intra_zone=False).attack_paths() == []


def test_scenario_names_the_worst_vulnerability_regardless_of_input_order():
    from app.services.risk.correlation import AssetCtx, CorrelationEngine, FlowCtx, VulnCtx

    def flow():
        return FlowCtx(
            src_any=True, src_nets=[], dst_any=False, dst_nets=["172.30.1.10/32"], src_zones=["Internet"], dst_zones=["Web"],
            services=[("tcp", 443, 443)], evidence_type="configured", confidence="high", reference={"rule_id": "1"}, firewall_finding_ids=[],
        )  # fmt: skip

    def vulns():
        return [
            VulnCtx("f1", "a1", "Weak thing", "medium", cve="CVE-2026-0002", cvss=5.3, port=443),
            VulnCtx("f2", "a1", "Bad thing", "critical", cve="CVE-2021-0001", cvss=9.8, kev=True, epss=0.9, port=443),
            VulnCtx("f3", "a1", "Mid thing", "high", cve="CVE-2024-0003", cvss=7.5, epss=0.8, port=443),
        ]

    titles = set()
    for order in (vulns(), list(reversed(vulns()))):
        eng = CorrelationEngine([AssetCtx("a1", "web", "172.30.1.10", "Web", "external_dmz", 3, False, [("tcp", 443)])], order, [flow()],
                                {"Internet": "internet", "Web": "external_dmz"}, [])  # fmt: skip
        titles.update(s.title for s in eng.scenarios())
    assert len(titles) == 1 and "CVE-2021-0001" in next(iter(titles)), titles


def test_scenario_score_counts_every_sensitive_zone_in_its_title():
    from app.services.risk.correlation import AssetCtx, CorrelationEngine, FlowCtx, VulnCtx

    def flow(src_zone, dst_zone, dst_nets, port, rule):
        return FlowCtx(
            src_any=src_zone == "Internet", src_nets=[] if src_zone == "Internet" else ["172.30.1.0/24"], dst_any=False, dst_nets=dst_nets,
            src_zones=[src_zone], dst_zones=[dst_zone], services=[("tcp", port, port)], evidence_type="configured", confidence="high",
            reference={"rule_id": rule}, firewall_finding_ids=[],
        )  # fmt: skip

    zones = {"Internet": "internet", "Web": "external_dmz", "DB": "database", "Corp": "corporate_lan"}
    flows = [
        flow("Internet", "Web", ["172.30.1.10/32"], 443, "1"),
        flow("Web", "DB", ["172.30.9.0/24"], 5432, "2"),
        flow("Web", "Corp", ["172.30.5.0/24"], 445, "3"),
    ]
    results = set()
    for order in (flows, list(reversed(flows))):
        eng = CorrelationEngine(
            [AssetCtx("a1", "web", "172.30.1.10", "Web", "external_dmz", 3, False, [("tcp", 443)])],
            [VulnCtx("f1", "a1", "Bad thing", "critical", cve="CVE-2021-0001", cvss=9.8, port=443)],
            order, zones, [],
        )  # fmt: skip
        (sc,) = eng.scenarios()
        reach = next(f for f in sc.factors if f["factor"] == "sensitive_reachability")
        assert sorted(reach["value"]) == ["Corp", "DB"] and "Corp, DB" in sc.title
        results.add((sc.title, sc.score, sc.description))
    assert len(results) == 1, results
