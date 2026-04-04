"""Campaign YAML Parser."""

from __future__ import annotations

from pathlib import Path

import yaml


def load_campaign(path: str | Path) -> dict:
    """Load and validate a campaign YAML file.

    Campaign YAML format:
        name: "Campaign Name"
        actor: "apt29_cozy_bear"
        targets:
          - ip: "10.0.1.100"
            hostname: "DC01"
          - ip: "10.0.1.50"
            hostname: "WS01"
        objectives:
          - "Full domain compromise"
        ethical:
          max_duration_minutes: 60
          log_file: "campaign.jsonl"

    Returns:
        Validated campaign dictionary.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Campaign file not found: {path}")

    with path.open(encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    # Validate required fields
    if "targets" not in data:
        raise ValueError("Campaign must define 'targets'")

    # Normalize targets
    targets = []
    for t in data["targets"]:
        if isinstance(t, dict):
            targets.append(t)
        elif isinstance(t, str):
            targets.append({"ip": t})
    data["targets"] = targets

    # Defaults
    data.setdefault("name", path.stem)
    data.setdefault("actor", "apt29_cozy_bear")
    data.setdefault("objectives", ["Full domain compromise"])

    return data
