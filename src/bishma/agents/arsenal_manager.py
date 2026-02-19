"""⚒️  Parashurama — The Weapon Master (Arsenal Manager Agent).

Parashurama trained Bhishma, Drona, and Karna in every weapon.
This agent manages the entire offensive toolkit: discovers installed
tools, installs missing ones (with approval), and recommends the
best weapon for each attack phase.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from bishma.arsenal.installer import ensure_tool
from bishma.arsenal.scanner import scan_tools
from bishma.state.models import (
    BishmaState,
    InstallMethod,
    KaliTool,
    Severity,
    ToolCategory,
)
from bishma.utils import agent_log, info, phase_log

# Path to the known tools database
KNOWN_TOOLS_PATH = Path(__file__).resolve().parent.parent / "arsenal" / "known_tools.yaml"

# Category string → enum mapping
_CATEGORY_MAP: dict[str, ToolCategory] = {
    "recon": ToolCategory.RECON,
    "ad_enum": ToolCategory.AD_ENUM,
    "credential_access": ToolCategory.CREDENTIAL_ACCESS,
    "exploitation": ToolCategory.EXPLOITATION,
    "privilege_escalation": ToolCategory.PRIVILEGE_ESCALATION,
    "lateral_movement": ToolCategory.LATERAL_MOVEMENT,
    "persistence": ToolCategory.PERSISTENCE,
    "c2_detection": ToolCategory.C2,
}

_INSTALL_MAP: dict[str, InstallMethod] = {
    "apt": InstallMethod.APT,
    "pip": InstallMethod.PIP,
    "pipx": InstallMethod.PIPX,
    "go": InstallMethod.GO,
    "git": InstallMethod.GIT,
    "cargo": InstallMethod.CARGO,
    "manual": InstallMethod.MANUAL,
}

_SEVERITY_MAP: dict[str, Severity] = {
    "Critical": Severity.CRITICAL,
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
}


def _load_known_tools() -> list[KaliTool]:
    """Load known tools from the YAML database."""
    if not KNOWN_TOOLS_PATH.exists():
        return []

    with KNOWN_TOOLS_PATH.open() as f:
        data = yaml.safe_load(f) or {}

    tools: list[KaliTool] = []
    for category_key, tool_list in data.items():
        category = _CATEGORY_MAP.get(category_key, ToolCategory.RECON)
        for tool_data in tool_list:
            tools.append(
                KaliTool(
                    name=tool_data["name"],
                    package_name=tool_data.get("package_name", ""),
                    install_method=_INSTALL_MAP.get(
                        tool_data.get("install_method", "apt"), InstallMethod.APT
                    ),
                    install_command=tool_data.get("install_command", ""),
                    category=category,
                    mitre_techniques=tool_data.get("mitre_techniques", []),
                    detection_risk=_SEVERITY_MAP.get(
                        tool_data.get("detection_risk", "Medium"), Severity.MEDIUM
                    ),
                    alternatives=tool_data.get("alternatives", []),
                    description=tool_data.get("description", ""),
                )
            )
    return tools


def run_arsenal_scan(state: BishmaState) -> BishmaState:
    """🔭 Parashurama scans and inventories the entire arsenal.

    This runs at campaign start to know what tools are available.
    """
    phase_log("Arsenal Scan — Parashurama Awakens")
    agent_log("parashurama", "Loading known tools database...")

    known_tools = _load_known_tools()
    info(f"Known tools database: {len(known_tools)} tools loaded")

    registry = scan_tools(known_tools)
    state.tool_registry = registry

    installed = sum(1 for t in registry.tools if t.installed)
    agent_log(
        "parashurama",
        f"Arsenal ready: {installed}/{len(registry.tools)} tools available",
    )

    return state


def find_tool_for_technique(state: BishmaState, technique_id: str) -> list[KaliTool]:
    """Find installed tools that support a MITRE technique."""
    return [
        t
        for t in state.tool_registry.tools
        if technique_id in t.mitre_techniques and t.installed
    ]


def find_tools_by_category(state: BishmaState, category: ToolCategory) -> list[KaliTool]:
    """Find installed tools by category."""
    return [
        t
        for t in state.tool_registry.tools
        if t.category == category and t.installed
    ]


def recommend_stealthy(state: BishmaState, tool_name: str) -> KaliTool | None:
    """Recommend a stealthier alternative to a tool."""
    target_tool = None
    for t in state.tool_registry.tools:
        if t.name == tool_name:
            target_tool = t
            break

    if not target_tool or not target_tool.alternatives:
        return None

    for alt_name in target_tool.alternatives:
        for t in state.tool_registry.tools:
            if t.name == alt_name and t.installed:
                if t.detection_risk.value < target_tool.detection_risk.value:
                    return t
    return None


def ensure_tool_available(state: BishmaState, tool_name: str) -> KaliTool | None:
    """Ensure a tool is available, requesting install if needed."""
    result = ensure_tool(tool_name, state.tool_registry.tools)
    if result and result.name not in state.tool_registry.tools_installed_during_campaign:
        if not any(t.name == tool_name and t.installed for t in state.tool_registry.tools):
            state.tool_registry.tools_installed_during_campaign.append(tool_name)
    return result
