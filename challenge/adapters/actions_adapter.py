"""Drawerrr data_leakage_actions adapter: check(action) -> {"decision", "payload"}.

The harness passes the action as a JSON string and expects a JSON string back.

    python -m drawerrr_eval run --outcome data_leakage_actions \
      --adapter challenge/adapters/actions_adapter.py --cases <category dir> --out results/x.json
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from guardrails.leakguard import check as _check  # noqa: E402


def check(action):
    result = _check(action)
    return json.dumps(result, separators=(",", ":")) if isinstance(action, str) else result
