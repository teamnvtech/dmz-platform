# 0006: Correlation and scoring stay in the Community Edition

**Status:** Accepted · 2026-12

## Context
The blueprint is open-core. Attack-path correlation is the feature that makes the project
useful and distinct; withholding it would leave the open-source edition a thin scanner wrapper.

## Decision
The Community Edition (this repository, Apache-2.0) includes all parsers, segmentation,
correlation, scoring, reports and the API. Possible commercial offerings focus on support,
managed deployment and organization-scale features, developed outside this repository.

## Consequences
- The public project is complete and independently useful.
- No code in this repository may depend on proprietary components.
