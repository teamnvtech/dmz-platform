# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through
[GitHub private vulnerability reporting](https://github.com/teamnvtech/dmz-platform/security/advisories/new).
Do not open a public issue.

Include the affected version or commit, a description, reproduction steps and the impact you
expect. Remove real IP addresses, hostnames and credentials from anything you send.

We aim to acknowledge reports within 3 business days and to agree on a fix and disclosure
timeline within 14 days. We credit reporters in the advisory unless you ask us not to.

## Supported versions

Until 1.0, security fixes are made on the latest release and `main` only.

## Scope

In scope: this repository's code, container images and default deployment configuration.

Out of scope: vulnerabilities in third-party scanners (report them upstream), findings that
require an already-compromised administrator account, and issues in deployments that ignore
the production checklist in [docs/installation.md](docs/installation.md).

## Using this tool responsibly

The platform can send network traffic to targets you approve. Only scan systems you own or
are authorized in writing to test. Scope enforcement is a safety net, not a substitute for
authorization.
