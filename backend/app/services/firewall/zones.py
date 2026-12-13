"""Maps normalized rule addresses / interface names to configured network zones."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from app.services.firewall.model import AddressSet, NormalizedRule

DMZ_TYPES = {"external_dmz", "internal_dmz", "application_dmz"}
SENSITIVE_TYPES = {"corporate_lan", "restricted", "database", "management"}
INTERNET = "internet"
ANY_ZONE = "*"


@dataclass
class ZoneRef:
    name: str
    zone_type: str
    cidrs: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    id: str | None = None

    def __post_init__(self) -> None:
        self.networks = [ipaddress.ip_network(c, strict=False) for c in self.cidrs]
        self._aliases = {a.lower() for a in self.aliases} | {self.name.lower()}

    def matches_name(self, name: str) -> bool:
        return name.lower() in self._aliases


@dataclass
class ZoneContext:
    zones: list[ZoneRef] = field(default_factory=list)

    def zone_for_ip(self, ip: str) -> ZoneRef | None:
        addr = ipaddress.ip_address(ip)
        best: tuple[int, ZoneRef] | None = None
        for z in self.zones:
            for n in z.networks:
                if addr.version == n.version and addr in n and (best is None or n.prefixlen > best[0]):
                    best = (n.prefixlen, z)
        if best:
            return best[1]
        if addr.is_global:
            return self.internet_zone()
        return None

    def internet_zone(self) -> ZoneRef | None:
        return next((z for z in self.zones if z.zone_type == INTERNET), None)

    def zone_by_name(self, name: str) -> ZoneRef | None:
        return next((z for z in self.zones if z.matches_name(name)), None)

    def zones_for_addresses(self, addrs: AddressSet) -> list[ZoneRef] | None:
        """Zones overlapped by an address set. ``None`` means 'any zone'."""
        if addrs.any:
            return None
        found: dict[str, ZoneRef] = {}
        for net in addrs.networks:
            matched = False
            for z in self.zones:
                if any(net.version == zn.version and net.overlaps(zn) for zn in z.networks):  # type: ignore[arg-type]
                    found[z.name] = z
                    matched = True
            if not matched and net.is_global:
                iz = self.internet_zone()
                if iz:
                    found[iz.name] = iz
        return list(found.values())

    def rule_zones(self, rule: NormalizedRule, side: str) -> list[ZoneRef] | None:
        names = rule.source_zones if side == "src" else rule.destination_zones
        addrs = rule.source if side == "src" else rule.destination
        by_name: list[ZoneRef] | None = None
        if names and not any(n.lower() == "any" for n in names):
            by_name = [z for z in self.zones if any(z.matches_name(n) for n in names)]
            if not by_name:
                by_name = None  # interface names not mapped to zones: fall back to addresses
        by_addr = self.zones_for_addresses(addrs)
        if by_name is not None and by_addr is not None:
            # both constrain: intersection (fall back to name mapping if addresses are unmapped)
            inter = [z for z in by_name if z in by_addr]
            return inter or by_name
        return by_name if by_name is not None else by_addr

    @staticmethod
    def types(zones: list[ZoneRef] | None) -> set[str]:
        return {ANY_ZONE} if zones is None else {z.zone_type for z in zones}


def includes_type(types: set[str], wanted: set[str] | str) -> bool:
    wanted_set = {wanted} if isinstance(wanted, str) else wanted
    return ANY_ZONE in types or bool(types & wanted_set)
