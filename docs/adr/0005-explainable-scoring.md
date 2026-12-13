# 0005: Explainable additive risk scoring

**Status:** Accepted · 2026-12

## Context
Users need to prioritize and to justify priorities to auditors and change boards. There is
no labeled dataset of DMZ compromises to train a model on.

## Decision
An additive score with named, bounded factors (severity, KEV, EPSS, exposure, reachability,
criticality, segmentation, compensating controls) multiplied by evidence confidence. Every
contribution is stored and shown.

## Consequences
- Scores are auditable and tunable; they are explicitly not probabilities.
- Weights are opinions; they are documented in docs/risk-model.md and open to change.
