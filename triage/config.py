"""Central configuration. Everything time-related is relative to NOW so runs are deterministic."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
OUTPUT_DIR = ROOT / "outputs"
TRACE_DIR = OUTPUT_DIR / "traces"
CASES_DIR = ROOT / "evals" / "cases"

# Fixed "current time" for the fictional world (see data/*.json).
NOW = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)

DUPLICATE_WINDOW = timedelta(minutes=30)
DEPLOY_CORRELATION_WINDOW = timedelta(hours=2)

# A report about service X may be caused by a deploy to one of its upstream dependencies.
DEPLOY_DEPENDENCIES: dict[str, list[str]] = {
    "checkout-web": ["payments-api", "auth-service"],
}
# Tolerance for an alert whose timestamp is slightly *after* the report (clock skew).
CLOCK_SKEW = timedelta(minutes=1)
