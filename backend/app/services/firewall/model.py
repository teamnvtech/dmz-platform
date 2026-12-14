"""Vendor-neutral normalized firewall model. Parsers produce these objects;
the analysis engine never sees vendor syntax (blueprint 3.2)."""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from typing import Any

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network
ANY = "any"

SERVICE_NAMES: dict[str, tuple[str, int]] = {
    "ftp": ("tcp", 21),
    "ssh": ("tcp", 22),
    "telnet": ("tcp", 23),
    "smtp": ("tcp", 25),
    "domain": ("udp", 53),
    "dns": ("udp", 53),
    "http": ("tcp", 80),
    "www": ("tcp", 80),
    "pop3": ("tcp", 110),
    "ntp": ("udp", 123),
    "netbios-ssn": ("tcp", 139),
    "imap": ("tcp", 143),
    "snmp": ("udp", 161),
    "ldap": ("tcp", 389),
    "https": ("tcp", 443),
    "smb": ("tcp", 445),
    "syslog": ("udp", 514),
    "ldaps": ("tcp", 636),
    "imaps": ("tcp", 993),
    "pop3s": ("tcp", 995),
    "sqlnet": ("tcp", 1521),
    "mssql": ("tcp", 1433),
    "mysql": ("tcp", 3306),
    "rdp": ("tcp", 3389),
    "postgres": ("tcp", 5432),
    "postgresql": ("tcp", 5432),
    "vnc": ("tcp", 5900),
    "redis": ("tcp", 6379),
    "http-alt": ("tcp", 8080),
    "kerberos": ("tcp", 88),
    "tftp": ("udp", 69),
    "lpd": ("tcp", 515),
    "mongodb": ("tcp", 27017),
    "winrm": ("tcp", 5985),
}


@dataclass
class AddressSet:
    """A set of addresses. ``any`` means unrestricted. Names that could not be
    resolved to addresses are kept in ``unresolved`` so the engine can report
    uncertainty instead of guessing."""

    any: bool = False
    networks: list[IPNet] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    labels: list[str] = field(default_factory=list)  # original object names, for evidence

    @classmethod
    def anything(cls) -> AddressSet:
        return cls(any=True, labels=["any"])

    @classmethod
    def of(cls, *cidrs: str) -> AddressSet:
        return cls(networks=[ipaddress.ip_network(c, strict=False) for c in cidrs], labels=list(cidrs))

    @property
    def resolved(self) -> bool:
        return not self.unresolved

    def add_cidr(self, cidr: str, label: str | None = None) -> None:
        self.networks.append(ipaddress.ip_network(cidr, strict=False))
        self.labels.append(label or cidr)

    def size(self) -> int:
        if self.any:
            return 2**32
        return sum(n.num_addresses for n in self.networks)

    def merge(self, other: AddressSet) -> None:
        """Add another set's addresses, without duplicates (nested groups that
        share members must not multiply the list)."""
        self.any = self.any or other.any
        self.networks = list(dict.fromkeys([*self.networks, *other.networks]))
        self.unresolved = list(dict.fromkeys([*self.unresolved, *other.unresolved]))

    def copy(self) -> AddressSet:
        return AddressSet(self.any, list(self.networks), list(self.unresolved), list(self.labels))

    def describe(self) -> list[str]:
        if self.any:
            return ["any"]
        return [str(n) for n in self.networks] + [f"?{u}" for u in self.unresolved]


@dataclass
class ServiceSpec:
    protocol: str = ANY  # tcp / udp / icmp / any
    ports: list[tuple[int, int]] = field(default_factory=list)  # empty => all ports for the protocol
    label: str = ""

    @property
    def is_any(self) -> bool:
        return self.protocol == ANY

    def describe(self) -> str:
        if self.is_any:
            return "any"
        if not self.ports:
            return f"{self.protocol}/any"
        parts = [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in self.ports]
        return f"{self.protocol}/{','.join(parts)}"

    def includes_port(self, protocol: str, port: int) -> bool:
        if self.is_any:
            return True
        if self.protocol != protocol:
            return False
        return not self.ports or any(lo <= port <= hi for lo, hi in self.ports)


@dataclass
class NormalizedRule:
    rule_id: str
    sequence: int
    action: str  # allow / deny
    source: AddressSet
    destination: AddressSet
    services: list[ServiceSpec]  # [] or [ServiceSpec()] => any service
    rule_set: str = "default"
    enabled: bool = True
    source_zones: list[str] = field(default_factory=list)  # interface/zone names, empty => any
    destination_zones: list[str] = field(default_factory=list)
    logging: bool | None = None  # None => unknown
    description: str = ""
    applications: list[str] = field(default_factory=list)
    hit_count: int | None = None
    last_hit: str | None = None
    uncertainties: list[str] = field(default_factory=list)
    raw: str = ""

    @property
    def any_service(self) -> bool:
        return not self.services or any(s.is_any for s in self.services)

    @property
    def fully_resolved(self) -> bool:
        return self.source.resolved and self.destination.resolved and not self.uncertainties

    def service_strings(self) -> list[str]:
        return ["any"] if self.any_service else [s.describe() for s in self.services]

    def includes_port(self, protocol: str, port: int) -> bool:
        return self.any_service or any(s.includes_port(protocol, port) for s in self.services)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "sequence": self.sequence,
            "rule_set": self.rule_set,
            "action": self.action,
            "enabled": self.enabled,
            "source": self.source.describe(),
            "destination": self.destination.describe(),
            "source_labels": self.source.labels,
            "destination_labels": self.destination.labels,
            "services": self.service_strings(),
            "source_zones": self.source_zones,
            "destination_zones": self.destination_zones,
            "logging": self.logging,
            "description": self.description,
            "applications": self.applications,
            "hit_count": self.hit_count,
            "last_hit": self.last_hit,
            "uncertainties": self.uncertainties,
            "raw": self.raw[:2000],
        }


@dataclass
class NatRule:
    rule_id: str
    kind: str  # static / dnat / snat / dynamic
    original_destination: AddressSet
    translated_destination: AddressSet
    services: list[ServiceSpec] = field(default_factory=list)
    source: AddressSet = field(default_factory=AddressSet.anything)
    interfaces: list[str] = field(default_factory=list)
    description: str = ""
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "kind": self.kind,
            "original_destination": self.original_destination.describe(),
            "translated_destination": self.translated_destination.describe(),
            "services": [s.describe() for s in self.services] or ["any"],
            "source": self.source.describe(),
            "interfaces": self.interfaces,
            "description": self.description,
            "raw": self.raw[:2000],
        }


@dataclass
class ManagementAccess:
    protocol: str  # ssh / telnet / http / https / snmp
    sources: AddressSet
    interface: str = ""
    raw: str = ""


@dataclass
class InterfaceInfo:
    name: str
    networks: list[IPNet] = field(default_factory=list)
    zone: str = ""
    security_level: int | None = None


@dataclass
class ParsedConfig:
    vendor: str
    hostname: str = ""
    rules: list[NormalizedRule] = field(default_factory=list)
    nat_rules: list[NatRule] = field(default_factory=list)
    management: list[ManagementAccess] = field(default_factory=list)
    interfaces: dict[str, InterfaceInfo] = field(default_factory=dict)
    default_actions: dict[str, str] = field(default_factory=dict)  # rule_set -> allow/deny
    warnings: list[str] = field(default_factory=list)
    global_logging: bool | None = None

    def summary(self) -> dict[str, Any]:
        d = asdict(self)
        return {
            "vendor": d["vendor"],
            "hostname": d["hostname"],
            "rules": len(self.rules),
            "nat_rules": len(self.nat_rules),
            "warnings": self.warnings,
        }


MAX_GROUP_DEPTH = 32  # deeper nesting is reported as unresolved


def unique_specs(specs: list[ServiceSpec]) -> list[ServiceSpec]:
    """Drop duplicate service specs (shared members of nested groups)."""
    seen: set[str] = set()
    out = []
    for s in specs:
        k = repr(s)
        if k not in seen:
            seen.add(k)
            out.append(s)
    return out


def parse_port_token(token: str) -> tuple[int, int]:
    token = token.strip()
    for sep in ("-", ":"):
        if sep in token:
            lo, hi = token.split(sep, 1)
            return int(lo), int(hi)
    if token.isdigit():
        p = int(token)
        return p, p
    if token.lower() in SERVICE_NAMES:
        p = SERVICE_NAMES[token.lower()][1]
        return p, p
    raise ValueError(f"unknown port {token!r}")
