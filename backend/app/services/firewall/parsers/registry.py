from app.services.firewall.parsers.base import ConfigParseError, FirewallParser
from app.services.firewall.parsers.checkpoint import CheckPointParser
from app.services.firewall.parsers.cisco_asa import CiscoAsaParser
from app.services.firewall.parsers.fortigate import FortiGateParser
from app.services.firewall.parsers.iptables import IptablesParser
from app.services.firewall.parsers.nftables import NftablesParser
from app.services.firewall.parsers.paloalto import PaloAltoParser
from app.services.firewall.parsers.pfsense import PfSenseParser

PARSERS: dict[str, type[FirewallParser]] = {
    p.vendor: p for p in (CiscoAsaParser, FortiGateParser, PaloAltoParser, CheckPointParser, PfSenseParser, IptablesParser, NftablesParser)
}
PARSERS["opnsense"] = PfSenseParser


def get_parser(vendor: str) -> FirewallParser:
    try:
        return PARSERS[vendor]()
    except KeyError:
        raise ConfigParseError(f"unsupported vendor '{vendor}'. Supported: {', '.join(sorted(PARSERS))}") from None


def detect_vendor(text: str) -> str | None:
    for vendor, p in PARSERS.items():
        if p.sniff(text):
            return vendor
    return None
