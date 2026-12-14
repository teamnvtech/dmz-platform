# Project status

**Version:** 0.3.0 · **Maturity:** beta, suitable for labs and
pilot deployments with review.

## What is solid
- Normalized firewall model and checks, covered by tests against sanitized samples for all
  seven supported vendors.
- Scope enforcement (CIDR subset, exclusions, DNS resolution, public-IP gating), with tests.
- Correlation engine, scoring and API, with end-to-end tests (101 backend tests, PostgreSQL).
- Attack-path search is linear in graph size and capped (5,000 paths), with regression tests
  for broad any-to-any rules; parsers are safe against circular and deeply nested groups.
- Tenant isolation and RBAC checks on every endpoint, with negative tests.

## Known limitations
- Parsers cover common syntax for each vendor, not every feature (for example dynamic
  objects, user-ID rules, VDOM inheritance, IPv6 corner cases). Unparsed constructs become
  warnings and uncertainty findings (FW-000) instead of silent gaps.
- Reachability is computed from configuration and observations; routing tables and
  asymmetric paths are not modeled yet.
- Risk scores are heuristics for prioritization, not probabilities.
- The compliance module provides evidence mapping, not certification.
- The scanner image needs access to the Debian package archive at build time.

## Support
Community support through GitHub issues. See [SECURITY.md](SECURITY.md) for vulnerabilities.
