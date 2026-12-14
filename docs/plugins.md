# Writing parsers and scanner plugins

Both extension points convert untrusted external formats into small, typed models. Keep them
pure: no database access, no network calls (except a scanner's own execution), and report
what you could not interpret instead of guessing.

## Firewall parsers

Location: `backend/app/services/firewall/parsers/`. Model: `services/firewall/model.py`.

```python
from app.services.firewall.model import AddressSet, NormalizedRule, ParsedConfig, ServiceSpec
from app.services.firewall.parsers.base import FirewallParser


class ExampleParser(FirewallParser):
    vendor = "example"              # stable id used in the API and registry
    display_name = "Example OS"

    @classmethod
    def sniff(cls, text: str) -> bool:
        return text.lstrip().startswith("example-os")

    def parse(self, text: str) -> ParsedConfig:
        cfg = ParsedConfig(vendor=self.vendor)
        cfg.rules.append(NormalizedRule(
            rule_id="10", sequence=1, action="allow",
            source=AddressSet.anything(), destination=AddressSet.from_strings(["192.0.2.10"]),
            services=[ServiceSpec("tcp", [(443, 443)])],
            source_zones=["outside"], destination_zones=["dmz"], logging=True,
        ))
        cfg.warnings.append("dynamic address groups are not resolved")
        return cfg
```

Then register it in `parsers/registry.py`.

Rules:

- `parse_bytes` (base class) enforces size limits and rejects binary input; parse XML only with
  `defusedxml`.
- Preserve **rule order** in `sequence`. The analyzer depends on it for shadowing and effective flows.
- Put object names you could not resolve into `AddressSet.unresolved`. The analyzer raises
  FW-000 uncertainty findings instead of treating them as "any" or "none".
- Put interface or zone names in `source_zones`/`destination_zones`; users map them to platform
  zones through zone aliases.
- Add a sanitized sample in `samples/firewalls/` and tests in `backend/tests/test_firewall.py`
  covering rule count, NAT, management access and at least one expected finding.

## Scanner plugins

Location: `backend/app/services/plugins/`. Interface: `ScannerPlugin` in `base.py`.

```python
class ExampleImporter(ScannerPlugin):
    name = "example"
    accepted_formats = ("json",)
    executes_network_traffic = False      # import-only

    def normalize_results(self, results: bytes) -> ScanResult:
        ...  # return ScanResult(hosts=[NormalizedHost(...)], vulns=[NormalizedVuln(...)])
```

Plugins that send traffic set `executes_network_traffic = True` and implement
`execute_assessment(scope, targets, options, should_cancel)`. They must:

1. Re-validate every target against the `ScopeDefinition` they receive.
2. Run binaries through `run_bounded` (no shell, hard timeout, process-group kill on cancel).
3. Use non-destructive options by default and pass the scope's rate limit and exclusions.
4. Return results through `ScanResult.restrict_to_scope(scope)` so nothing out of scope is stored.

Register the plugin in `plugins/registry.py` and add a sample under `samples/scanners/`.

## Live collectors

Location: `backend/app/services/firewall/collectors.py`. A collector is a function
`(httpx.Client, ConnectionSettings) -> (filename, bytes)` registered in `VENDOR_COLLECTORS`.
It must only read, use the vendor's documented export interface, and return exactly what the
vendor's parser accepts. Add the vendor to `lab/fwsim/device.py` so the collector is tested
over real HTTP (`backend/tests/test_collection.py`) without vendor images.
