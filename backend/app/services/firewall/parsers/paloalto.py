"""Palo Alto Networks PAN-OS XML configuration parser (running-config.xml)."""

from __future__ import annotations

import ipaddress
from xml.etree.ElementTree import Element  # noqa: S405  (types only; parsing uses defusedxml)

from defusedxml import ElementTree as SafeET

from app.services.firewall.model import (
    MAX_GROUP_DEPTH,
    AddressSet,
    InterfaceInfo,
    ManagementAccess,
    NatRule,
    NormalizedRule,
    ParsedConfig,
    ServiceSpec,
    parse_port_token,
    unique_specs,
)
from app.services.firewall.parsers.base import ConfigParseError, FirewallParser

PREDEFINED = {
    "service-http": [ServiceSpec("tcp", [(80, 80), (8080, 8080)])],
    "service-https": [ServiceSpec("tcp", [(443, 443)])],
}
APP_DEFAULT_PORTS = {
    "web-browsing": [ServiceSpec("tcp", [(80, 80)])],
    "ssl": [ServiceSpec("tcp", [(443, 443)])],
    "ssh": [ServiceSpec("tcp", [(22, 22)])],
    "ms-rdp": [ServiceSpec("tcp", [(3389, 3389)])],
    "dns": [ServiceSpec("udp", [(53, 53)]), ServiceSpec("tcp", [(53, 53)])],
    "smtp": [ServiceSpec("tcp", [(25, 25)])],
    "ftp": [ServiceSpec("tcp", [(21, 21)])],
    "telnet": [ServiceSpec("tcp", [(23, 23)])],
    "mysql": [ServiceSpec("tcp", [(3306, 3306)])],
    "mssql-db": [ServiceSpec("tcp", [(1433, 1433)])],
    "postgres": [ServiceSpec("tcp", [(5432, 5432)])],
    "ntp": [ServiceSpec("udp", [(123, 123)])],
    "snmp": [ServiceSpec("udp", [(161, 161)])],
    "ms-ds-smb": [ServiceSpec("tcp", [(445, 445)])],
    "ldap": [ServiceSpec("tcp", [(389, 389)])],
}


def _members(node: Element | None, path: str) -> list[str]:
    if node is None:
        return []
    return [m.text or "" for m in node.findall(f"{path}/member")]


class PaloAltoParser(FirewallParser):
    vendor = "paloalto"
    display_name = "Palo Alto Networks PAN-OS (XML)"

    @classmethod
    def sniff(cls, text: str) -> bool:
        return "<config" in text and ("<rulebase>" in text or "<rulebase " in text)

    def parse(self, text: str) -> ParsedConfig:
        try:
            root = SafeET.fromstring(text)
        except Exception as exc:  # defusedxml raises several types
            raise ConfigParseError(f"invalid PAN-OS XML: {exc}") from exc
        if root.tag != "config":
            raise ConfigParseError("PAN-OS export must have <config> as root")
        cfg = ParsedConfig(vendor=self.vendor)
        cfg.hostname = (root.findtext(".//deviceconfig/system/hostname") or "").strip()
        vsys_list = root.findall("./devices/entry/vsys/entry")
        shared = root.find("./shared")
        if root.find(".//pre-rulebase") is not None:
            cfg.warnings.append("Panorama pre/post-rulebase found; only local vsys rulebases are evaluated")
        if not vsys_list:
            raise ConfigParseError("no vsys found in PAN-OS configuration")

        addrs: dict[str, AddressSet] = {}
        groups: dict[str, list[str]] = {}
        services: dict[str, list[ServiceSpec]] = dict(PREDEFINED)
        svc_groups: dict[str, list[str]] = {}
        scopes = [s for s in [shared, *vsys_list] if s is not None]
        for scope in scopes:
            for e in scope.findall("./address/entry"):
                name = e.get("name", "")
                a = AddressSet(labels=[name])
                try:
                    if (v := e.findtext("ip-netmask")) is not None:
                        a.add_cidr(v.strip())
                    elif (v := e.findtext("ip-range")) is not None:
                        lo, hi = v.split("-")
                        for n in ipaddress.summarize_address_range(ipaddress.ip_address(lo.strip()), ipaddress.ip_address(hi.strip())):
                            a.add_cidr(str(n))
                    else:
                        a.unresolved.append(f"fqdn/wildcard address {name}")
                except ValueError:
                    a.unresolved.append(name)
                addrs[name] = a
            for e in scope.findall("./address-group/entry"):
                groups[e.get("name", "")] = _members(e, "static")
                if e.find("dynamic") is not None:
                    groups[e.get("name", "")] = ["__dynamic__"]
            for e in scope.findall("./service/entry"):
                specs = []
                for proto in ("tcp", "udp"):
                    port = e.findtext(f"protocol/{proto}/port")
                    if port:
                        try:
                            specs.append(ServiceSpec(proto, [parse_port_token(p) for p in port.split(",")]))
                        except ValueError:
                            specs.append(ServiceSpec(proto))
                services[e.get("name", "")] = specs
            for e in scope.findall("./service-group/entry"):
                svc_groups[e.get("name", "")] = _members(e, "members")

        group_cache: dict[str, AddressSet] = {}
        stack: set[str] = set()

        def group(n: str, depth: int) -> AddressSet:
            if n in group_cache:
                return group_cache[n]
            if n in stack or depth > MAX_GROUP_DEPTH:
                return AddressSet(unresolved=[f"address group {n} (circular or too deeply nested)"])
            stack.add(n)
            sub = resolve(groups[n], depth + 1)
            stack.discard(n)
            group_cache[n] = sub
            return sub

        def resolve(names: list[str], depth: int = 0) -> AddressSet:
            out = AddressSet(labels=list(names))
            for n in dict.fromkeys(names):
                if n == "any":
                    out.any = True
                elif n in addrs:
                    out.merge(addrs[n])
                elif n in groups:
                    if groups[n] == ["__dynamic__"]:
                        out.unresolved.append(f"dynamic address group {n}")
                        continue
                    out.merge(group(n, depth))
                else:
                    try:
                        out.add_cidr(n)
                    except ValueError:
                        out.unresolved.append(n)
            return out

        svc_cache: dict[tuple[str, tuple[str, ...]], list[ServiceSpec]] = {}
        svc_stack: set[str] = set()

        def svc(names: list[str], apps: list[str], unc: list[str], depth: int = 0) -> list[ServiceSpec]:
            out: list[ServiceSpec] = []
            for n in dict.fromkeys(names):
                if n == "any":
                    return [ServiceSpec("any")]
                if n == "application-default":
                    if "any" in apps:
                        return [ServiceSpec("any")]
                    for app in apps:
                        if app in APP_DEFAULT_PORTS:
                            out += APP_DEFAULT_PORTS[app]
                        else:
                            unc.append(f"default ports of application '{app}' unknown")
                elif n in services:
                    out += services[n]
                elif n in svc_groups:
                    if n in svc_stack or depth > MAX_GROUP_DEPTH:
                        unc.append(f"service group {n} is circular or too deeply nested")
                        continue
                    key = (n, tuple(apps))
                    if key not in svc_cache:
                        svc_stack.add(n)
                        svc_cache[key] = svc(svc_groups[n], apps, unc, depth + 1)
                        svc_stack.discard(n)
                    out += svc_cache[key]
                else:
                    unc.append(f"service {n} not defined in export")
            return unique_specs(out)

        zone_ifaces: dict[str, list[str]] = {}
        for vs in vsys_list:
            for z in vs.findall("./zone/entry"):
                zone_ifaces[z.get("name", "")] = _members(z, "network/layer3")
        iface_ips: dict[str, list[str]] = {}
        mgmt_profile_of: dict[str, str] = {}
        for e in root.iter("entry"):
            l3 = e.find("layer3")
            if l3 is not None:
                iface_ips[e.get("name", "")] = [i.get("name", "") for i in l3.findall("ip/entry")]
                prof = l3.findtext("interface-management-profile")
                if prof:
                    mgmt_profile_of[e.get("name", "")] = prof
        for zone, ifs in zone_ifaces.items():
            info = InterfaceInfo(name=zone, zone=zone)
            for i in ifs:
                for ip in iface_ips.get(i, []):
                    try:
                        info.networks.append(ipaddress.ip_network(ip, strict=False))
                    except ValueError:
                        pass
            cfg.interfaces[zone] = info
        for prof in root.findall(".//interface-management-profile/entry"):
            pname = prof.get("name", "")
            permitted = [p.get("name", "") for p in prof.findall("permitted-ip/entry")]
            src = AddressSet.anything() if not permitted else resolve(permitted)
            ifs = [i for i, p in mgmt_profile_of.items() if p == pname]
            for proto in ("telnet", "http", "ssh", "https", "snmp"):
                if (prof.findtext(proto) or "").strip() == "yes":
                    for i in ifs or [""]:
                        cfg.management.append(ManagementAccess(proto, src, i, f"interface-management-profile {pname}"))

        seq = 0
        for vs in vsys_list:
            for e in vs.findall("./rulebase/security/rules/entry"):
                seq += 1
                unc: list[str] = []
                apps = _members(e, "application") or ["any"]
                src = resolve(_members(e, "source") or ["any"])
                dst = resolve(_members(e, "destination") or ["any"])
                if (e.findtext("negate-source") or "no") == "yes" or (e.findtext("negate-destination") or "no") == "yes":
                    unc.append("negated source/destination not modelled")
                if _members(e, "source-user") not in ([], ["any"]):
                    unc.append("user-based match not evaluated")
                specs = svc(_members(e, "service") or ["any"], apps, unc)
                action = (e.findtext("action") or "deny").strip()
                cfg.rules.append(
                    NormalizedRule(
                        rule_id=e.get("name", f"rule-{seq}"),
                        sequence=seq,
                        rule_set=f"vsys {vs.get('name')}",
                        action="allow" if action == "allow" else "deny",
                        source=src,
                        destination=dst,
                        services=[] if any(s.is_any for s in specs) else specs,
                        source_zones=[z for z in _members(e, "from") if z != "any"],
                        destination_zones=[z for z in _members(e, "to") if z != "any"],
                        enabled=(e.findtext("disabled") or "no").strip() != "yes",
                        logging=(e.findtext("log-end") or "yes").strip() == "yes" or (e.findtext("log-start") or "no").strip() == "yes",
                        description=(e.findtext("description") or "").strip(),
                        applications=[a for a in apps if a != "any"],
                        uncertainties=unc,
                        raw=SafeET.tostring(e, encoding="unicode")[:2000],
                    )
                )
            cfg.default_actions[f"vsys {vs.get('name')}"] = "deny"
            for e in vs.findall("./rulebase/nat/rules/entry"):
                dt = e.find("destination-translation")
                if dt is None:
                    continue
                translated = resolve([dt.findtext("translated-address") or ""])
                orig = resolve(_members(e, "destination") or ["any"])
                port = dt.findtext("translated-port")
                specs = svc(_members(e, "service") or ["any"], ["any"], [])
                if any(s.is_any for s in specs):
                    specs = []
                cfg.nat_rules.append(
                    NatRule(
                        e.get("name", ""),
                        "dnat",
                        orig,
                        translated,
                        specs,
                        interfaces=_members(e, "from"),
                        description=(e.findtext("description") or "") + (f" (to port {port})" if port else ""),
                    )
                )
        return cfg
