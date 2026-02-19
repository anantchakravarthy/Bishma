"""CALDERA-Inspired Atomic Abilities — Pre-built technique implementations.

Each Ability maps a MITRE ATT&CK technique to an executable command
with input/output parameters, cleanup steps, and platform targeting.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from pydantic import BaseModel, Field

from bishma.utils import agent_log, info


class Ability(BaseModel):
    """A single atomic ability (CALDERA-style).

    An ability is a specific implementation of a MITRE ATT&CK technique
    that can be executed on a target. It includes the command template,
    required inputs, expected outputs, and cleanup procedure.
    """

    id: str = Field(default="", description="Unique ability ID")
    name: str = Field(default="", description="Human-readable name")
    description: str = Field(default="")
    tactic: str = Field(default="", description="MITRE ATT&CK tactic")
    technique_id: str = Field(default="", description="e.g., T1558.003")
    technique_name: str = Field(default="", description="e.g., Kerberoasting")
    executor: str = Field(
        default="sh",
        description="Executor type: sh, psh (PowerShell), cmd, python",
    )
    platform: str = Field(default="linux", description="linux, windows, darwin")
    command: str = Field(default="", description="Command template with #{variables}")
    cleanup: str = Field(default="", description="Cleanup command (undo persistence)")
    input_params: dict[str, str] = Field(
        default_factory=dict,
        description="Required input parameters: name -> description",
    )
    output_params: dict[str, str] = Field(
        default_factory=dict,
        description="Output parameters captured from execution",
    )
    detection_risk: str = Field(default="medium", description="low, medium, high, critical")
    requires_elevation: bool = Field(default=False)
    timeout_seconds: int = Field(default=60)


class AbilityRegistry:
    """Registry of all available atomic abilities.

    Loads abilities from YAML ability packs and provides lookup
    by technique ID, tactic, or platform.
    """

    def __init__(self) -> None:
        self.abilities: list[Ability] = []

    def load_from_yaml(self, path: Path) -> None:
        """Load abilities from a YAML ability pack file."""
        if not path.exists():
            return

        with path.open() as f:
            data = yaml.safe_load(f) or {}

        for tactic, ability_list in data.items():
            if not isinstance(ability_list, list):
                continue
            for ab_data in ability_list:
                ability = Ability(
                    id=ab_data.get("id", ""),
                    name=ab_data.get("name", ""),
                    description=ab_data.get("description", ""),
                    tactic=tactic,
                    technique_id=ab_data.get("technique_id", ""),
                    technique_name=ab_data.get("technique_name", ""),
                    executor=ab_data.get("executor", "sh"),
                    platform=ab_data.get("platform", "linux"),
                    command=ab_data.get("command", ""),
                    cleanup=ab_data.get("cleanup", ""),
                    input_params=ab_data.get("input_params", {}),
                    output_params=ab_data.get("output_params", {}),
                    detection_risk=ab_data.get("detection_risk", "medium"),
                    requires_elevation=ab_data.get("requires_elevation", False),
                    timeout_seconds=ab_data.get("timeout_seconds", 60),
                )
                self.abilities.append(ability)

        agent_log("vyasa", f"Loaded {len(self.abilities)} abilities from {path.name}")

    def load_default(self) -> None:
        """Load the default ability packs shipped with Bishma."""
        packs_path = Path(__file__).resolve().parent / "ability_packs.yaml"
        self.load_from_yaml(packs_path)

    def find_by_technique(self, technique_id: str) -> list[Ability]:
        """Find abilities implementing a specific MITRE technique."""
        return [a for a in self.abilities if a.technique_id == technique_id]

    def find_by_tactic(self, tactic: str) -> list[Ability]:
        """Find abilities for a specific tactic."""
        return [
            a for a in self.abilities
            if a.tactic.lower() == tactic.lower()
        ]

    def find_by_platform(self, platform: str) -> list[Ability]:
        """Find abilities for a specific platform."""
        return [
            a for a in self.abilities
            if a.platform.lower() == platform.lower()
        ]

    def find_stealthy(self, technique_id: str) -> Ability | None:
        """Find the stealthiest ability for a technique."""
        abilities = self.find_by_technique(technique_id)
        risk_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        abilities.sort(key=lambda a: risk_order.get(a.detection_risk, 2))
        return abilities[0] if abilities else None

    def render_command(self, ability: Ability, params: dict[str, str]) -> str:
        """Render a command template with actual parameter values.

        Args:
            ability: The ability to render.
            params: Dict of parameter name -> value.

        Returns:
            Rendered command string ready for execution.
        """
        command = ability.command
        for key, value in params.items():
            command = command.replace(f"#{{{key}}}", value)
        return command

    def list_all(self) -> list[dict[str, str]]:
        """List all abilities with summary info."""
        return [
            {
                "id": a.id,
                "name": a.name,
                "technique": f"{a.technique_id} ({a.technique_name})",
                "tactic": a.tactic,
                "risk": a.detection_risk,
                "platform": a.platform,
            }
            for a in self.abilities
        ]
