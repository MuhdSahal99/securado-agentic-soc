"""Load tests reuse the use-case fixtures and scripted model from tests/use_cases."""

import sys
from pathlib import Path

USE_CASES = str(Path(__file__).resolve().parents[1] / "use_cases")
if USE_CASES not in sys.path:
    sys.path.insert(0, USE_CASES)
