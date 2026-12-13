"""Shared constants for orchestrator tests: real profiles and workflows."""

from pathlib import Path

from securado.harness.context import load_role_profile
from securado.orchestrator.functions import STEP_FUNCTIONS
from securado.orchestrator.workflow import load_workflows

ROOT = Path(__file__).parents[2]
PROFILES = {
    p.role: p for p in (load_role_profile(f) for f in (ROOT / "configs" / "agents").glob("*"))
}
CATALOG = load_workflows(ROOT / "configs" / "workflows", PROFILES, set(STEP_FUNCTIONS))
