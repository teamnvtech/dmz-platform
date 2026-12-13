# Roadmap

Priorities are shaped by users. Open an issue or join a discussion to influence them.

## Next (0.2)
- More parser coverage: Juniper SRX, Cisco FTD (FMC export), AWS security groups and NACLs,
  Azure NSGs; object-group edge cases reported by users.
- Optional Batfish backend for vendor semantics the native parsers do not cover.
- Rule change simulation: "what new paths would this change request open?"
- Jira / ServiceNow remediation ticket export; SIEM forwarding of findings.
- Helm chart for Kubernetes.

## Later
- Scheduled discovery with change alerts (new host, new port, new path).
- Cloud DMZ models (load balancers, WAFs, security groups) in the same attack graph.
- Evidence package export for auditors.
- Plugin packaging via Python entry points for third-party parsers and importers.

## Not planned for the Community Edition
- Exploitation or credentialed attack tooling. The platform reasons about reachability
  and known vulnerabilities; it does not attempt to break in.
