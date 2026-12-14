"""Authorization boundary for every assessment (blueprint 13.3).

A target is accepted only if *every* address it covers is inside the approved
scope, outside the exclusion list, and (unless explicitly allowed) private.
Hostnames must be listed in the scope *and* resolve exclusively to in-scope
addresses; the resolved IPs (not the name) are what get scanned, so DNS
changes or redirects cannot expand the scope."""

from __future__ import annotations

import ipaddress
import re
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


def _resolve_target(scope: ScopeDefinition, target: str, resolver: Resolver) -> ValidatedTarget:
    """Scope-check one CIDR, address or hostname. No size limit is applied here."""
    t = target.strip()
    if not t or any(c in t for c in " ;|&$`\n\t"):
        raise ScopeViolation(f"Malformed target: {target!r}")
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        net = None
    if net is not None:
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


def validate_target(scope: ScopeDefinition, target: str, resolver: Resolver = default_resolver) -> ValidatedTarget:
    v = _resolve_target(scope, target, resolver)
    total = sum(n.num_addresses for n in v.networks)
    if total > scope.max_hosts:
        raise ScopeViolation(f"Target {v.original} covers {total} addresses (limit {scope.max_hosts})")
    return v


def validate_targets(scope: ScopeDefinition, targets: list[str], resolver: Resolver = default_resolver) -> list[ValidatedTarget]:
    if not targets:
        raise ScopeViolation("No targets supplied")
    validated = [validate_target(scope, t, resolver) for t in targets]
    total = sum(n.num_addresses for v in validated for n in v.networks)
    if total > scope.max_hosts:
        raise ScopeViolation(f"Job covers {total} addresses (limit {scope.max_hosts})")
    return validated


# ------------------------------------------------------------ target planning
_RANGE_GLUE = re.compile(r"(\d)\s*-\s*(\d)")
_SEPARATORS = re.compile(r"[\s,;]+")


def _range_to_cidrs(token: str) -> list[str] | None:
    """`10.0.0.5-10.0.0.40` or the short form `10.0.0.5-40` -> covering CIDRs.
    Returns None when the token is not an address range (e.g. a hostname)."""
    left, sep, right = token.partition("-")
    if not sep:
        return None
    try:
        first = ipaddress.ip_address(left)
    except ValueError:
        return None
    try:
        last = ipaddress.ip_address(right)
    except ValueError:
        if first.version != 4 or not right.isdigit() or int(right) > 255:
            raise ScopeViolation(f"Malformed range: {token!r}") from None
        last = ipaddress.ip_address(f"{left.rsplit('.', 1)[0]}.{int(right)}")
    if first.version != last.version or int(last) < int(first):
        raise ScopeViolation(f"Malformed range: {token!r} (the end is before the start)")
    return [str(n) for n in ipaddress.summarize_address_range(first, last)]  # type: ignore[type-var]


def expand_targets(targets: Iterable[str]) -> list[str]:
    """Split free-form input (commas, spaces, new lines) and turn address ranges
    into CIDRs. Nothing is scope-checked here."""
    out: list[str] = []
    for raw in targets:
        for token in _SEPARATORS.split(_RANGE_GLUE.sub(r"\1-\2", raw.strip())):
            if not token:
                continue
            out.extend(_range_to_cidrs(token) or [token])
    return out


def scope_targets(scope: ScopeDefinition) -> list[str]:
    """Every approved range minus the exclusions, plus the approved hostnames."""
    nets: list[IPNet] = []
    for net in scope._allowed:
        parts = [net]
        for ex in scope._excluded:
            nxt: list[IPNet] = []
            for part in parts:
                if part.version != ex.version or not part.overlaps(ex):
                    nxt.append(part)
                elif part.subnet_of(ex):  # type: ignore[arg-type]
                    continue
                else:
                    nxt.extend(part.address_exclude(ex))  # type: ignore[arg-type]
            parts = nxt
        nets.extend(parts)
    return [str(n) for n in nets] + sorted(scope._hostnames)


def plan_jobs(
    scope: ScopeDefinition,
    targets: list[str],
    resolver: Resolver = default_resolver,
    max_total: int = 262_144,
) -> list[list[str]]:
    """Scope-check free-form targets and split them into jobs of at most
    `scope.max_hosts` addresses each. Every address is checked against the
    scope before anything is queued; a single out-of-scope item rejects the
    whole request."""
    items = expand_targets(targets)
    if not items:
        raise ScopeViolation("No targets supplied")
    nets: list[IPNet] = []
    names: list[tuple[str, int]] = []
    for item in items:
        v = _resolve_target(scope, item, resolver)
        try:
            ipaddress.ip_network(item, strict=False)
            nets.extend(v.networks)
        except ValueError:  # a hostname: the worker re-resolves it, so it is queued by name
            names.append((v.original, len(v.networks)))
    merged: list[IPNet] = []
    for version in (4, 6):
        merged.extend(ipaddress.collapse_addresses([n for n in nets if n.version == version]))  # type: ignore[type-var]
    total = sum(n.num_addresses for n in merged) + sum(c for _, c in names)
    if total > max_total:
        raise ScopeViolation(f"Request covers {total} addresses (limit {max_total} per request)")
    chunk_bits = max(scope.max_hosts, 1).bit_length() - 1  # largest power of two <= max_hosts
    pieces: list[tuple[str, int]] = []
    for net in merged:
        if net.num_addresses <= scope.max_hosts:
            pieces.append((str(net), net.num_addresses))
        else:
            prefix = net.max_prefixlen - chunk_bits
            pieces.extend((str(sub), sub.num_addresses) for sub in net.subnets(new_prefix=prefix))
    pieces.extend(names)
    jobs: list[list[str]] = []
    current: list[str] = []
    size = 0
    for label, count in pieces:
        if count > scope.max_hosts:
            raise ScopeViolation(f"Target {label} covers {count} addresses (limit {scope.max_hosts})")
        if current and size + count > scope.max_hosts:
            jobs.append(current)
            current, size = [], 0
        current.append(label)
        size += count
    if current:
        jobs.append(current)
    return jobs


def ip_in_scope(scope: ScopeDefinition, ip: str) -> bool:
    try:
        _check_network(scope, ipaddress.ip_network(ip), ip)
        return True
    except (ScopeViolation, ValueError):
        return False
