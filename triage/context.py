"""M2: load mock context and incident files. Fails loudly on malformed data."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from pydantic import TypeAdapter

from .config import DATA_DIR
from .schemas import (
    Alert, Context, Deployment, Incident, Owner, PastIncident, Runbook, ServiceHealth,
)


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise FileNotFoundError(f"Missing required data file: {path}") from None
    except json.JSONDecodeError as e:
        raise ValueError(f"Malformed JSON in {path}: {e}") from e


def load_context(data_dir: Path = DATA_DIR, overrides: Optional[dict] = None) -> Context:
    """Load all mock data. `overrides` lets an eval case replace a whole section
    (keys: runbooks, past_incidents, deployments, service_health, alerts, owners)."""
    raw = {
        "runbooks": _read_json(data_dir / "runbooks.json"),
        "past_incidents": _read_json(data_dir / "past_incidents.json"),
        "deployments": _read_json(data_dir / "deployments.json"),
        "service_health": _read_json(data_dir / "service_health.json"),
        "alerts": _read_json(data_dir / "alert_history.json"),
        "owners": _read_json(data_dir / "owners.json"),
    }
    for key, value in (overrides or {}).items():
        if key not in raw:
            raise ValueError(f"Unknown context override section: {key!r}")
        raw[key] = value
    return Context.model_validate(raw)


def load_case(path: Path) -> dict:
    """Return the raw case dict. A case file is {incident, expected?, context_overrides?}
    or just a bare incident object."""
    data = _read_json(path)
    return data if "incident" in data else {"incident": data}


def load_incident(path: Path) -> Incident:
    return Incident.model_validate(load_case(path)["incident"])
