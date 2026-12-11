"""Starter module: fixture loading + record processing (offline, no networking)."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_fixture(relative_path):
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Path outside project")
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else text


def process_record(record):
    """Validate one http observation and return the scored report (see CONTRACT.md)."""
    from scanner import scan_observation
    return scan_observation(record)
