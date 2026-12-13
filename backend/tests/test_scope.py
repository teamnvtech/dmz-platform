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
