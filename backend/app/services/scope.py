"""Authorization boundary for every assessment (blueprint 13.3).

A target is accepted only if *every* address it covers is inside the approved
scope, outside the exclusion list, and (unless explicitly allowed) private.
Hostnames must be listed in the scope *and* resolve exclusively to in-scope
addresses; the resolved IPs (not the name) are what get scanned, so DNS
changes or redirects cannot expand the scope."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from app.core.errors import ScopeViolation

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str], list[str]]


def default_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    return sorted({str(i[4][0]) for i in infos})


@dataclass
class ScopeDefinition:
    allowed_cidrs: list[str]
    allowed_hostnames: list[str] = field(default_factory=list)
    excluded_cidrs: list[str] = field(default_factory=list)
    allow_public_ips: bool = False
    max_hosts: int = 4096

    def __post_init__(self) -> None:
        self._allowed = [ipaddress.ip_network(c, strict=False) for c in self.allowed_cidrs]
        self._excluded = [ipaddress.ip_network(c, strict=False) for c in self.excluded_cidrs]
        self._hostnames = {h.lower().rstrip(".") for h in self.allowed_hostnames}


@dataclass
class ValidatedTarget:
    original: str
    networks: list[IPNet]

    @property
    def nmap_args(self) -> list[str]:
        return [str(n) if n.num_addresses > 1 else str(n.network_address) for n in self.networks]


def _within(net: IPNet, nets: Iterable[IPNet]) -> bool:
    return any(net.version == n.version and net.subnet_of(n) for n in nets)  # type: ignore[arg-type]


def _overlaps(net: IPNet, nets: Iterable[IPNet]) -> bool:
    return any(net.version == n.version and net.overlaps(n) for n in nets)  # type: ignore[arg-type]


def _is_public(net: IPNet) -> bool:
    return not (net.is_private or net.is_loopback or net.is_link_local)


def _check_network(scope: ScopeDefinition, net: IPNet, label: str) -> None:
    if not _within(net, scope._allowed):
        raise ScopeViolation(f"Target {label} is outside the approved scope")
    if _overlaps(net, scope._excluded):
        raise ScopeViolation(f"Target {label} overlaps an excluded range")
    if _is_public(net) and not scope.allow_public_ips:
        raise ScopeViolation(f"Target {label} is a public address and the scope does not allow public IPs")


def validate_target(scope: ScopeDefinition, target: str, resolver: Resolver = default_resolver) -> ValidatedTarget:
    t = target.strip()
    if not t or any(c in t for c in " ;|&$`\n\t"):
        raise ScopeViolation(f"Malformed target: {target!r}")
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.num_addresses > scope.max_hosts:
            raise ScopeViolation(f"Target {t} covers {net.num_addresses} addresses (limit {scope.max_hosts})")
        _check_network(scope, net, t)
        return ValidatedTarget(t, [net])
    name = t.lower().rstrip(".")
    if name not in scope._hostnames:
        raise ScopeViolation(f"Hostname {t} is not listed in the approved scope")
    try:
        ips = resolver(name)
    except OSError as exc:
        raise ScopeViolation(f"Hostname {t} could not be resolved") from exc
    if not ips:
        raise ScopeViolation(f"Hostname {t} did not resolve")
    nets = [ipaddress.ip_network(ip) for ip in ips]
    for n in nets:
        _check_network(scope, n, f"{t} ({n.network_address})")
    return ValidatedTarget(t, nets)


def validate_targets(scope: ScopeDefinition, targets: list[str], resolver: Resolver = default_resolver) -> list[ValidatedTarget]:
    if not targets:
        raise ScopeViolation("No targets supplied")
    validated = [validate_target(scope, t, resolver) for t in targets]
    total = sum(n.num_addresses for v in validated for n in v.networks)
    if total > scope.max_hosts:
        raise ScopeViolation(f"Job covers {total} addresses (limit {scope.max_hosts})")
    return validated


def ip_in_scope(scope: ScopeDefinition, ip: str) -> bool:
    try:
        _check_network(scope, ipaddress.ip_network(ip), ip)
        return True
    except (ScopeViolation, ValueError):
        return False
