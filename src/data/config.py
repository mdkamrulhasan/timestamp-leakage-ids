"""Load a dataset config and resolve the data directory (CLI > env var > YAML)."""
from __future__ import annotations

import os
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_config(path: str | Path, data_dir: str | None = None) -> dict:
    with open(path) as f:
        cfg = yaml.safe_load(f)
    chosen = data_dir or os.environ.get("LZD_DATA_DIR") or cfg["data_dir"]
    p = Path(chosen).expanduser()
    cfg["data_dir"] = p if p.is_absolute() else REPO_ROOT / p
    return cfg
