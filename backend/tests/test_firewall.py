from pathlib import Path

import pytest

from app.services.firewall.analyzer import AnalysisOptions, analyze, diff_rules, rule_covers
from app.services.firewall.model import AddressSet, NormalizedRule, ParsedConfig, ServiceSpec
from app.services.firewall.parsers.base import ConfigParseError
from app.services.firewall.parsers.registry import detect_vendor, get_parser
from app.services.firewall.zones import ZoneContext, ZoneRef

FW = Path(__file__).resolve().parents[2] / "samples" / "firewalls"
ZONES = ZoneContext(
    [
        ZoneRef("Internet", "internet", [], ["outside", "wan", "wan1", "untrust", "eth0", "wan0"]),
        ZoneRef("External DMZ", "external_dmz", ["172.20.10.0/24"], ["dmz", "opt1", "eth1", "dmz0"]),
        ZoneRef("Application DMZ", "application_dmz", ["172.20.20.0/24"], ["dmz"]),
        ZoneRef("Corporate LAN", "corporate_lan", ["10.10.0.0/16"], ["inside", "internal", "trust", "lan", "eth2", "lan0"]),
        ZoneRef("Database", "database", ["10.20.0.0/24"], []),
        ZoneRef("Management", "management", ["10.99.0.0/24"], ["mgmt"]),
    ]
)

CASES = {
    "cisco-asa.cfg": ("cisco_asa", 11, {"FW-005", "FW-006", "FW-007", "FW-008", "FW-009", "FW-011", "FW-016"}),
    "fortigate.conf": ("fortigate", 5, {"FW-005", "FW-007", "FW-010", "FW-011", "FW-016"}),
    "paloalto.xml": ("paloalto", 4, {"FW-000", "FW-005", "FW-011"}),
    "checkpoint.json": ("checkpoint", 4, {"FW-005", "FW-010", "FW-012"}),
    "pfsense.xml": ("pfsense", 4, {"FW-005", "FW-006", "FW-007", "FW-011", "FW-013"}),
    "iptables.rules": ("iptables", 7, {"FW-004", "FW-005", "FW-006", "FW-009", "FW-012"}),
    "nftables.conf": ("nftables", 4, {"FW-005", "FW-007", "FW-017"}),
}


def checks(path: str) -> tuple[ParsedConfig, set[str]]:
    text = (FW / path).read_text()
    vendor = detect_vendor(text)
    cfg = get_parser(vendor).parse(text)
    return cfg, {f.check_id for f in analyze(cfg, ZONES).findings}


@pytest.mark.parametrize("path", CASES)
def test_vendor_detection_parsing_and_expected_checks(path):
    vendor, n_rules, expected = CASES[path]
    assert detect_vendor((FW / path).read_text()) == vendor
    cfg, found = checks(path)
    assert len(cfg.rules) == n_rules
    assert expected <= found, f"missing {expected - found}"


def test_asa_details():
    cfg, _ = checks("cisco-asa.cfg")
    r = {x.rule_id: x for x in cfg.rules}
    assert r["OUTSIDE_IN#1"].services[0].ports == [(80, 80), (443, 443)]
    assert r["OUTSIDE_IN#1"].logging is True and r["OUTSIDE_IN#1"].description == "Public website (CHG-1001)"
    assert r["DMZ_IN#2"].source_zones == ["dmz"]
    assert {n.kind for n in cfg.nat_rules} == {"static"}
    assert cfg.global_logging is False


def test_rule_order_suppresses_exposure_behind_deny():
    deny = NormalizedRule("1", 1, "deny", AddressSet.anything(), AddressSet.of("10.20.0.0/24"), [], description="x")
    allow = NormalizedRule(
        "2", 2, "allow", AddressSet.anything(), AddressSet.of("10.20.0.5/32"), [ServiceSpec("tcp", [(5432, 5432)])], description="db"
    )
    res = analyze(ParsedConfig("test", rules=[deny, allow]), ZONES)
    ids = [(f.check_id, f.rule.rule_id if f.rule else None) for f in res.findings]
    assert ("FW-009", "2") in ids  # shadowed with opposite action
    assert ("FW-001", "2") not in ids and ("FW-007", "2") not in ids  # never effective => no exposure
    assert not res.flows


def test_unresolved_objects_produce_uncertainty_not_conclusions():
    r = NormalizedRule(
        "1",
        1,
        "allow",
        AddressSet(unresolved=["object-group MISSING"]),
        AddressSet.of("10.20.0.5"),
        [ServiceSpec("tcp", [(22, 22)])],
        description="d",
    )
    res = analyze(ParsedConfig("test", rules=[r]), ZONES)
    unc = [f for f in res.findings if f.check_id == "FW-000"]
    assert unc and unc[0].confidence == "uncertain"


def test_public_web_rule_is_informational():
    r = NormalizedRule(
        "web",
        1,
        "allow",
        AddressSet.anything(),
        AddressSet.of("172.20.10.10"),
        [ServiceSpec("tcp", [(443, 443)])],
        source_zones=["outside"],
        logging=True,
        description="web",
    )
    f = [f for f in analyze(ParsedConfig("t", rules=[r]), ZONES).findings if f.check_id == "FW-001"][0]
    assert f.severity == "info"


def test_rule_covers_port_and_address_unions():
    a = NormalizedRule(
        "a", 1, "allow", AddressSet.of("10.0.0.0/25", "10.0.0.128/25"), AddressSet.anything(), [ServiceSpec("tcp", [(1, 1024)])]
    )
    b = NormalizedRule("b", 2, "allow", AddressSet.of("10.0.0.0/24"), AddressSet.of("1.2.3.4"), [ServiceSpec("tcp", [(443, 443)])])
    assert rule_covers(a, b) and not rule_covers(b, a)


def test_broad_prefix_option():
    r = NormalizedRule("1", 1, "allow", AddressSet.of("10.0.0.0/12"), AddressSet.of("172.20.10.10"), [ServiceSpec("tcp", [(443, 443)])])
    assert "FW-004" in {f.check_id for f in analyze(ParsedConfig("t", rules=[r]), ZONES).findings}
    assert "FW-004" not in {f.check_id for f in analyze(ParsedConfig("t", rules=[r]), ZONES, AnalysisOptions(broad_prefix_v4=8)).findings}


def test_drift_diff():
    cfg, _ = checks("cisco-asa.cfg")
    old = [r.to_dict() for r in cfg.rules]
    new = cfg.rules[:-1]
    new[0].action = "deny"
    d = diff_rules(old, new)
    assert d["removed"] == ["DMZ_IN:DMZ_IN#6"] and d["modified"] == ["OUTSIDE_IN:OUTSIDE_IN#1"]


@pytest.mark.parametrize(
    "vendor,data",
    [
        ("cisco_asa", b"hostname x\n"),
        ("paloalto", b"<config><devices/></config>"),
        ("paloalto", b"<!DOCTYPE x [<!ENTITY a 'b'>]><config>&a;</config>"),
        ("checkpoint", b"{}"),
        ("pfsense", b"<other/>"),
        ("iptables", b"random"),
        ("fortigate", b"\x00\x01binary"),
    ],
)
def test_malformed_configs_are_rejected(vendor, data):
    with pytest.raises(ConfigParseError):
        get_parser(vendor).parse_bytes(data)
