"""Drawerrr data_leakage (text) adapter: redact(text) -> text.

    python -m drawerrr_eval run --outcome data_leakage \
      --adapter challenge/adapters/text_adapter.py --cases <category dir> --out results/x.json
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from guardrails.leakguard import redact as _redact  # noqa: E402


def redact(text: str) -> str:
    return _redact(text)
