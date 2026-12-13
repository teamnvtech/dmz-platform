"""Maps findings to framework controls. Mappings record *relevance* and
evidence; they never declare an organization compliant or non-compliant."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

CATALOG_PATH = Path(__file__).with_name("catalog.json")


@lru_cache
def catalog() -> dict[str, Any]:
    return json.loads(CATALOG_PATH.read_text())


def controls_for(finding_type: str, check_id: str) -> list[tuple[str, str]]:
    m = catalog()["mappings"]
    return [tuple(x) for x in m.get(check_id, m.get(finding_type, []))]  # type: ignore[misc]


def rationale(finding_type: str, check_id: str, framework: str, control: str) -> str:
    return (
        f"Finding type '{finding_type}'{f' (check {check_id})' if check_id else ''} provides assessment evidence "
        f"relevant to {framework} {control}. Mapping indicates relevance only and is not a compliance determination."
    )
