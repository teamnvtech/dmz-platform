# Contributing

Thank you for helping improve the DMZ platform. Issues, sanitized sample configs, parsers,
importers, docs and fixes are all welcome.

## Ground rules

- Be kind. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- **Never commit real network data.** Use documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24) or RFC 1918 lab ranges, and remove secrets, hashes and SNMP communities.
- Security issues go to [SECURITY.md](SECURITY.md), not public issues.
- Changes that touch scanning must keep scope enforcement, rate limits and the
  non-destructive defaults. Explain the safety impact in the pull request.

## Development setup

See the Development section in the [README](README.md). Backend tests need a local
PostgreSQL that the `dmz` user can create databases on (`DMZ_TEST_DATABASE_URL` overrides the
default `postgresql+psycopg://dmz:dmz@localhost:5432/dmz_test`).

## Pull requests

1. Open an issue first for large changes so we can agree on the approach.
2. Keep pull requests focused. Add or update tests; parsers need a sample in `samples/firewalls/`
   and tests in `backend/tests/test_firewall.py`.
3. CI must pass: ruff, pytest, migration drift check, frontend typecheck, tests and build.
4. Database changes need an Alembic migration (`alembic revision --autogenerate`) that
   upgrades and downgrades cleanly.

## Adding a firewall parser or scanner importer

Read [docs/plugins.md](docs/plugins.md). A parser converts vendor text into the normalized
model (`ParsedConfig`); it should report what it could not interpret through `warnings` and
uncertainty findings rather than guessing.

## Licensing of contributions

By submitting a contribution you agree that it is licensed under the Apache License 2.0
(inbound = outbound, as described in section 5 of the license), and that you have the right
to submit it. Please sign off your commits (`git commit -s`) to certify the
[Developer Certificate of Origin](https://developercertificate.org/). No separate CLA is
required.
