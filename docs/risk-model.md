# Risk model

> Scores rank findings for remediation. They are **not** probabilities of compromise, and an
> attack path is evidence of possible reachability, not proof of exploitability.

## Contextual score (0–100)

Implemented in `backend/app/services/risk/scoring.py`. Each factor's contribution is stored
with the finding and shown in the UI and reports.

| Factor | Max contribution | Source |
| --- | --- | --- |
| Technical severity | 35 | CVSS base score / 10 × 35, or a severity default |
| Known exploited | 15 | CISA KEV listing |
| Exploit prediction | 15 | FIRST EPSS probability × 15 |
| Internet exposure | 15 observed / 10 configured | Halved when exposure of the affected service is not confirmed |
| Sensitive reachability | 15 | 9 per reachable sensitive zone (database, management, corporate, restricted), capped |
| Asset criticality | 10 | Business criticality 1–5 |
| Segmentation weakness | 5 | Related firewall/segmentation findings |
| Compensating controls | −10 | Documented controls (asset tag `compensating:<name>`), 5 each |

The sum is multiplied by evidence confidence (high 1.0, medium 0.9, low 0.75, uncertain 0.6)
and capped at 100. Bands: critical ≥ 75, high ≥ 55, medium ≥ 30, otherwise low. Weights are
defined in `RiskWeights` and can be tuned in code.

## Exposure scenarios (RISK-001)

The correlation engine (`services/risk/correlation.py`) builds a directed graph:

- **Nodes:** `internet`, each zone, each asset.
- **Edges:** effective allow flows from every firewall (after rule order, shadowing and NAT),
  observed connectivity from validation checks, and documented connections. Each edge carries
  ports, evidence type (`configured`, `observed`, `documented`, `inferred`), confidence and a
  reference (device and rule id, check id, or relationship id).

A scenario is a path from `internet` to a sensitive zone or asset. A hop is treated as
*exploitable* only if the asset has an open vulnerability on a port the incoming edge allows.
One scenario is produced per Internet entry asset; other paths from the same entry are listed
as alternates. Scenario severity uses the same scoring with sensitive reachability and the
strongest vulnerability on the path.

## Posture score (dashboard)

A single headline number: 100 minus three bounded penalties.

- Open vulnerabilities, severity-weighted per asset: up to 40.
- Firewall and segmentation findings, severity-weighted with square-root damping: up to 30.
- Exposure scenarios, 10 each for critical/high and 5 otherwise: up to 30.

It is a trend indicator for one environment, not a benchmark across organizations.

## Limitations

- Routing, asymmetric paths and host-based controls other than imported iptables/nftables
  rules are not modeled.
- Unparsed firewall constructs are reported as uncertainty findings (FW-000) and lower
  confidence; they are not assumed to deny.
- Vulnerability-to-port mapping relies on scanner evidence. Findings without a port are
  attached to the asset but do not mark a hop as exploitable.
