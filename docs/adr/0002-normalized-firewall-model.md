# 0002: Native parsers into a normalized firewall model

**Status:** Accepted · 2026-12

## Context
Firewall analysis is the core differentiator. Options were Batfish (mature vendor semantics,
JVM service, large footprint, limited coverage of some vendor exports such as Check Point
Management API JSON) or native parsers into our own model.

## Decision
Write lightweight native parsers for seven common formats, producing a small normalized model
(`AddressSet`, `ServiceSpec`, `NormalizedRule`, `NatRule`, `ManagementAccess`). The analyzer is
rule-order aware and reports anything it cannot interpret as uncertainty (FW-000).

## Consequences
- No extra runtime service; the CLI works without a database.
- Parsers will miss rare constructs; we surface that explicitly and rely on community samples.
- A Batfish-backed parser can be added later behind the same `FirewallParser` interface for
  vendors or features where its semantics are better (see ROADMAP).
