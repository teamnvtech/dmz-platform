"""Parser plugin interface. Each vendor parser is independent; the central
engine only consumes ``ParsedConfig`` (blueprint 3.2)."""

from __future__ import annotations

from abc import ABC, abstractmethod

from app.services.firewall.model import ParsedConfig

MAX_CONFIG_BYTES = 20 * 1024 * 1024


class ConfigParseError(ValueError):
    pass


class FirewallParser(ABC):
    vendor: str
    display_name: str
    version: str = "1.0"

    def parse_bytes(self, data: bytes) -> ParsedConfig:
        if len(data) > MAX_CONFIG_BYTES:
            raise ConfigParseError("configuration file too large")
        if b"\x00" in data[:4096]:
            raise ConfigParseError("binary data is not a supported configuration export")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("latin-1")
        return self.parse(text)

    @abstractmethod
    def parse(self, text: str) -> ParsedConfig: ...

    @classmethod
    def sniff(cls, text: str) -> bool:
        return False
