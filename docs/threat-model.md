# Threat model

Scope: the Community Edition deployed with the provided Docker Compose stack.
Method: STRIDE over the main data flows. Reviewed for release 0.2.0.

## Assets worth protecting

1. Firewall configurations: they describe the network and may contain secrets (hashes, keys).
2. Findings and attack paths: a map of how to break in.
3. Scan capability: misuse could attack third parties or disrupt production.
4. Credentials: user passwords, tokens, integration secrets, the encryption key.
5. Audit trail integrity.

## Trust boundaries

Browser ↔ nginx ↔ API; API ↔ PostgreSQL/Redis; workers ↔ Redis; scanner-worker ↔ target
networks; workers ↔ intelligence feeds and optional webhook/LLM endpoints; uploaded files
(configs, scanner reports, CSV, feed files) entering parsers.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| **Spoofing:** stolen or guessed credentials | bcrypt, lockout (5 attempts / 15 min), short-lived access tokens, rotated refresh tokens with reuse revocation, OIDC with IdP MFA |
| **Tampering:** malicious config or report uploads (XXE, billion laughs, huge files, binary blobs) | `defusedxml`, size limits, binary rejection, parsers never execute content, no shell |
| **Tampering:** audit log alteration | PostgreSQL trigger blocks `UPDATE`/`DELETE` on `audit_logs` |
| **Repudiation:** denying a scan or approval | Audit log records user, action, resource, source IP and parameters for logins, approvals, scans, imports, status changes |
| **Information disclosure:** cross-tenant access | Every query scoped by organization; foreign IDs return 404; tests cover it |
| **Information disclosure:** configs or secrets at rest | Fernet encryption for configurations, evidence and integration secrets; secrets redacted from logs; secrets never returned by the API |
| **Information disclosure:** CSV export used for formula injection | Cells starting with `=`, `+`, `-`, `@` are escaped |
| **Information disclosure:** optional LLM assistant | Off by default; when enabled only the finding's evidence bundle is sent to the endpoint you configure |
| **Denial of service:** runaway scans | Rate limit per scope, max hosts, hard timeouts, cancellation, dedicated scanner queue |
| **Denial of service:** crafted configs or graphs (circular object groups, any-to-any rules over thousands of vulnerable assets) | Group expansion is memoized with cycle detection; attack-path search is linear in graph size and capped; uploads are parsed in the thread pool, not the API event loop |
| **Information disclosure:** scanner callbacks to third parties | Nuclei always runs with `-no-interactsh` (no public OAST servers) and `-disable-redirects` |
| **Elevation of privilege:** DNS rebinding past the scope check | Scanners and live collection connect to the exact addresses that were scope-checked; hostnames are only used for the Host header and TLS SNI |
| **Elevation of privilege:** analyst starts scans of arbitrary targets | Scans need the `scan` permission and an approved, unexpired scope; targets, resolved hostnames and results are checked against it; public IPs need explicit opt-in |
| **Elevation of privilege:** command injection via targets or options | Targets validated as IPs/CIDRs/hostnames with strict characters; argv lists without a shell; `--` before targets; scanner options limited to named profiles |
| **Information disclosure / SSRF:** live collection used to reach arbitrary hosts or leak device credentials | Only `admin` can set a connection; the host (and every address it resolves to) must be inside an approved scope at collection time; redirects are not followed; proxies from the environment are ignored; responses are size-limited; the secret is encrypted, never returned and never logged; collectors only issue read requests |
| **Misuse:** scanning third parties | Scope approval with authorization reference and expiry; non-destructive defaults; documentation and UI warnings |

## Residual risks and assumptions

- A compromised `org_admin` can approve any scope in their organization.
- Live collection stores device credentials. Use dedicated read-only accounts; a database plus encryption-key compromise exposes them.
- The database and Redis are trusted and reachable only on the internal Compose network.
- The host running containers is trusted; the encryption key sits in its environment.
- Nmap and Nuclei themselves are trusted third-party code.
- Parsers may mis-model uncommon vendor syntax; results are labeled with confidence and
  uncertainty findings rather than presented as certain.
