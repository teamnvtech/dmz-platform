import ipaddress

import pytest

from app.core.errors import ScopeViolation
from app.services.scope import ScopeDefinition, ip_in_scope, validate_target, validate_targets

SCOPE = ScopeDefinition(
    allowed_cidrs=["172.20.0.0/16", "10.20.0.0/24"],
    allowed_hostnames=["dmz-web-01.lab"],
    excluded_cidrs=["172.20.10.250/32"],
    max_hosts=70000,
)


def resolver(ips):
    return lambda _name: ips


def test_accepts_in_scope_ip_and_subnet():
    assert validate_target(SCOPE, "172.20.10.10").networks[0].num_addresses == 1
    assert validate_target(SCOPE, "172.20.20.0/24").nmap_args == ["172.20.20.0/24"]


@pytest.mark.parametrize("target", ["8.8.8.8", "10.21.0.1", "172.0.0.0/8", "10.20.0.0/23"])
def test_rejects_out_of_scope(target):
    with pytest.raises(ScopeViolation):
        validate_target(SCOPE, target)


def test_rejects_exclusion_overlap():
    with pytest.raises(ScopeViolation, match="excluded"):
        validate_target(SCOPE, "172.20.10.248/29")


def test_public_ip_requires_explicit_permission():
    with pytest.raises(ScopeViolation, match="public"):
        validate_target(ScopeDefinition(allowed_cidrs=["1.1.1.0/24"]), "1.1.1.1")
    assert validate_target(ScopeDefinition(allowed_cidrs=["1.1.1.0/24"], allow_public_ips=True), "1.1.1.1")


def test_hostname_must_be_listed_and_resolve_in_scope():
    assert validate_target(SCOPE, "dmz-web-01.lab", resolver(["172.20.10.10"])).networks
    with pytest.raises(ScopeViolation, match="not listed"):
        validate_target(SCOPE, "other.lab", resolver(["172.20.10.10"]))
    with pytest.raises(ScopeViolation, match="outside"):  # DNS must not bypass scope
        validate_target(SCOPE, "dmz-web-01.lab", resolver(["172.20.10.10", "8.8.8.8"]))


@pytest.mark.parametrize("target", ["172.20.10.10; rm -rf /", "$(id)", "a b", "", "172.20.10.10|x"])
def test_rejects_malformed_targets(target):
    with pytest.raises(ScopeViolation):
        validate_target(SCOPE, target)


def test_host_limit():
    small = ScopeDefinition(allowed_cidrs=["172.20.0.0/16"], max_hosts=256)
    with pytest.raises(ScopeViolation, match="limit"):
        validate_target(small, "172.20.0.0/20")
    with pytest.raises(ScopeViolation, match="limit"):
        validate_targets(small, ["172.20.1.0/24", "172.20.2.0/24"])


def test_ip_in_scope():
    assert ip_in_scope(SCOPE, "10.20.0.5")
    assert not ip_in_scope(SCOPE, "172.20.10.250")
    assert not ip_in_scope(SCOPE, "not-an-ip")


# ------------------------------------------------------------ ranges and job planning
from app.services.scope import expand_targets, plan_jobs, scope_targets  # noqa: E402


def _scope(**kw):
    return ScopeDefinition(
        **{"allowed_cidrs": ["10.50.0.0/16", "172.20.10.0/24"], "excluded_cidrs": ["10.50.9.0/24"], "max_hosts": 4096, **kw}
    )


def test_expand_ranges_and_lists():
    assert expand_targets(["10.50.0.4-10.50.0.7"]) == ["10.50.0.4/30"]
    assert expand_targets(["10.50.0.4-7"]) == ["10.50.0.4/30"]
    assert expand_targets(["10.50.0.4 - 10.50.0.7"]) == ["10.50.0.4/30"]
    assert expand_targets(["10.50.1.0/24, 10.50.2.1\n172.20.10.5;web-1.lab"]) == ["10.50.1.0/24", "10.50.2.1", "172.20.10.5", "web-1.lab"]
    assert expand_targets(["10.50.0.1-10.50.0.2"]) == ["10.50.0.1/32", "10.50.0.2/32"]


@pytest.mark.parametrize("bad", ["10.50.0.9-10.50.0.1", "10.50.0.1-999", "10.50.0.1-fe80::1", "10.50.0.1-x"])
def test_malformed_ranges_rejected(bad):
    with pytest.raises(ScopeViolation):
        expand_targets([bad])


def test_plan_splits_large_range_into_jobs():
    jobs = plan_jobs(_scope(), ["10.50.16.0/20", "10.50.32.0-10.50.47.255"])
    assert jobs == [["10.50.16.0/20"], ["10.50.32.0/20"]]
    jobs = plan_jobs(_scope(excluded_cidrs=[]), ["10.50.0.0/16"])
    assert len(jobs) == 16 and all(len(j) == 1 and j[0].endswith("/20") for j in jobs)


def test_plan_packs_small_targets_and_merges_duplicates():
    jobs = plan_jobs(_scope(), ["10.50.1.0/24 10.50.1.7 10.50.2.0/24", "172.20.10.0/24"])
    assert jobs == [["10.50.1.0/24", "10.50.2.0/24", "172.20.10.0/24"]]


def test_plan_rejects_out_of_scope_range_entirely():
    with pytest.raises(ScopeViolation):
        plan_jobs(_scope(), ["10.50.1.0/24", "10.51.0.0-10.51.0.10"])
    with pytest.raises(ScopeViolation):  # range crossing an excluded block
        plan_jobs(_scope(), ["10.50.8.250-10.50.9.5"])
    with pytest.raises(ScopeViolation):  # public
        plan_jobs(_scope(), ["8.8.8.8-8.8.8.9"])
    with pytest.raises(ScopeViolation):
        plan_jobs(_scope(), ["  ,  "])


def test_plan_enforces_request_cap():
    with pytest.raises(ScopeViolation, match="per request"):
        plan_jobs(_scope(excluded_cidrs=[]), ["10.50.0.0/16"], max_total=4096)


def test_whole_scope_skips_exclusions():
    scope = _scope()
    targets = scope_targets(scope)
    assert "10.50.9.0/24" not in targets and "172.20.10.0/24" in targets
    jobs = plan_jobs(scope, targets)
    covered = sum(ipaddress.ip_network(t).num_addresses for j in jobs for t in j)
    assert covered == 65536 - 256 + 256
    assert all(sum(ipaddress.ip_network(t).num_addresses for t in j) <= 4096 for j in jobs)


def test_plan_hostnames_use_resolver_and_stay_by_name():
    scope = _scope(allowed_hostnames=["web-1.lab"])
    assert plan_jobs(scope, ["web-1.lab"], resolver=lambda _h: ["10.50.3.3"]) == [["web-1.lab"]]
    with pytest.raises(ScopeViolation):
        plan_jobs(scope, ["web-1.lab"], resolver=lambda _h: ["10.60.0.1"])
