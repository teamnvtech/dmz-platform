"""pfSense and OPNsense config.xml parser (legacy filter rules + port forwards)."""

from __future__ import annotations

import ipaddress
from xml.etree.ElementTree import Element  # noqa: S405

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
)
from app.services.firewall.parsers.base import ConfigParseError, FirewallParser


class PfSenseParser(FirewallParser):
    vendor = "pfsense"
    display_name = "pfSense / OPNsense (config.xml)"

    @classmethod
    def sniff(cls, text: str) -> bool:
        head = text[:4096]
        return ("<pfsense" in head or "<opnsense" in head) and "<filter" in text

    def parse(self, text: str) -> ParsedConfig:
        try:
            root = SafeET.fromstring(text)
        except Exception as exc:
            raise ConfigParseError(f"invalid config.xml: {exc}") from exc
        if root.tag not in {"pfsense", "opnsense"}:
            raise ConfigParseError("root element must be <pfsense> or <opnsense>")
        cfg = ParsedConfig(vendor="opnsense" if root.tag == "opnsense" else "pfsense")
        cfg.hostname = (root.findtext("system/hostname") or "").strip()
        ifaces: dict[str, InterfaceInfo] = {}
        iface_ip: dict[str, str] = {}
        ifs_el = root.find("interfaces")
        for e in list(ifs_el) if ifs_el is not None else []:
            info = InterfaceInfo(name=e.tag, zone=(e.findtext("descr") or e.tag).strip())
            ip, sn = (e.findtext("ipaddr") or "").strip(), (e.findtext("subnet") or "").strip()
            try:
                if ip and sn:
                    info.networks.append(ipaddress.ip_network(f"{ip}/{sn}", strict=False))
                    iface_ip[e.tag] = ip
            except ValueError:
                pass
            ifaces[e.tag] = info
        cfg.interfaces = ifaces
        aliases: dict[str, tuple[str, list[str]]] = {}
        for a in root.findall("aliases/alias"):
            aliases[(a.findtext("name") or "").strip()] = ((a.findtext("type") or "").strip(), (a.findtext("address") or "").split())

        alias_cache: dict[str, AddressSet] = {}
        alias_stack: set[str] = set()

        def alias_addrs(name: str, depth: int = 0) -> AddressSet:
            if name in alias_cache:
                return alias_cache[name].copy()
            typ, vals = aliases[name]
            out = AddressSet(labels=[name])
            if typ not in {"host", "network"}:
                out.unresolved.append(f"{typ} alias {name}")
                return out
            if name in alias_stack or depth > MAX_GROUP_DEPTH:
                out.unresolved.append(f"alias {name} (circular or too deeply nested)")
                return out
            alias_stack.add(name)
            for v in dict.fromkeys(vals):
                if v in aliases:
                    out.merge(alias_addrs(v, depth + 1))
                    continue
                try:
                    out.add_cidr(v)
                except ValueError:
                    out.unresolved.append(v)
            alias_stack.discard(name)
            alias_cache[name] = out
            return out.copy()

        def endpoint(node: Element | None, unc: list[str]) -> AddressSet:
            if node is None or node.find("any") is not None:
                return AddressSet.anything()
            if node.find("not") is not None:
                unc.append("negated address ('not') not modelled")
            net = (node.findtext("network") or "").strip()
            addr = (node.findtext("address") or "").strip()
            if net:
                key = net.removesuffix("ip")
                if net == "(self)" or net.endswith("ip"):
                    ip = iface_ip.get(key) if net != "(self)" else None
                    return AddressSet.of(ip) if ip else AddressSet(unresolved=[net], labels=[net])
                if key in ifaces and ifaces[key].networks:
                    return AddressSet(networks=list(ifaces[key].networks), labels=[f"{key} net"])
                return AddressSet(unresolved=[f"network {net}"], labels=[net])
            if addr:
                if addr in aliases:
                    return alias_addrs(addr)
                try:
                    return AddressSet.of(addr)
                except ValueError:
                    return AddressSet(unresolved=[addr], labels=[addr])
            return AddressSet.anything()

        def ports(proto: str, node: Element | None, unc: list[str]) -> list[ServiceSpec]:
            protos = {"tcp/udp": ["tcp", "udp"], "": ["any"], "any": ["any"]}.get(proto, [proto])
            port = (node.findtext("port") or "").strip() if node is not None else ""
            rng: list[tuple[int, int]] = []
            if port:
                if port in aliases:
                    for p in aliases[port][1]:
                        try:
                            rng.append(parse_port_token(p))
                        except ValueError:
                            unc.append(f"port alias value {p}")
                else:
                    try:
                        rng = [parse_port_token(port)]
                    except ValueError:
                        unc.append(f"port {port} not understood")
            return [ServiceSpec(p, rng if p in {"tcp", "udp"} else []) for p in protos]

        seq = 0
        counters: dict[str, int] = {}
        for r in root.findall("filter/rule"):
            seq += 1
            unc: list[str] = []
            iface = (r.findtext("interface") or "").strip()
            if "," in iface:
                unc.append("floating rule on multiple interfaces")
            typ = (r.findtext("type") or "pass").strip()
            proto = (r.findtext("protocol") or "any").strip()
            specs = ports(proto, r.find("destination"), unc)
            counters[iface] = counters.get(iface, 0) + 1
            descr = (r.findtext("descr") or "").strip()
            cfg.rules.append(
                NormalizedRule(
                    rule_id=(r.findtext("tracker") or f"{iface}#{counters[iface]}").strip(),
                    sequence=seq,
                    rule_set=f"interface {iface}",
                    action="allow" if typ == "pass" else "deny",
                    source=endpoint(r.find("source"), unc),
                    destination=endpoint(r.find("destination"), unc),
                    services=[] if any(s.is_any for s in specs) else specs,
                    source_zones=[i for i in iface.split(",") if i],
                    enabled=r.find("disabled") is None,
                    logging=r.find("log") is not None,
                    description=descr,
                    uncertainties=unc,
                    raw=SafeET.tostring(r, encoding="unicode")[:2000],
                )
            )
        for iface in counters:
            cfg.default_actions[f"interface {iface}"] = "deny"
        for i, r in enumerate(root.findall("nat/rule"), 1):
            unc = []
            target = (r.findtext("target") or "").strip()
            t = alias_addrs(target) if target in aliases else (AddressSet.of(target) if target else AddressSet(unresolved=["target"]))
            lport = (r.findtext("local-port") or "").strip()
            cfg.nat_rules.append(
                NatRule(
                    f"port-forward {i}",
                    "dnat",
                    endpoint(r.find("destination"), unc),
                    t,
                    ports((r.findtext("protocol") or "tcp").strip(), r.find("destination"), unc),
                    interfaces=[(r.findtext("interface") or "").strip()],
                    description=((r.findtext("descr") or "") + (f" (local port {lport})" if lport else "")).strip(),
                    raw=SafeET.tostring(r, encoding="unicode")[:2000],
                )
            )
        if root.find("OPNsense/Firewall/Filter/rules") is not None:
            cfg.warnings.append("OPNsense MVC (automation) filter rules are not evaluated")
        if (root.findtext("system/webgui/protocol") or "").strip() == "http":
            lan = AddressSet(networks=list(ifaces["lan"].networks)) if "lan" in ifaces and ifaces["lan"].networks else AddressSet.anything()
            cfg.management.append(ManagementAccess("http", lan, "lan", "system/webgui/protocol=http"))
        return cfg
