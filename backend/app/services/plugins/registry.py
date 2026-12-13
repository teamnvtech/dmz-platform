from app.services.plugins.base import PluginError, ScannerPlugin
from app.services.plugins.importers import NucleiPlugin, OpenVasPlugin, TrivyPlugin, ZapPlugin
from app.services.plugins.nmap import NmapPlugin

PLUGINS: dict[str, type[ScannerPlugin]] = {p.name: p for p in (NmapPlugin, NucleiPlugin, TrivyPlugin, OpenVasPlugin, ZapPlugin)}


def get_plugin(name: str) -> ScannerPlugin:
    try:
        return PLUGINS[name]()
    except KeyError:
        raise PluginError(f"unknown plugin '{name}'. Available: {', '.join(sorted(PLUGINS))}") from None
