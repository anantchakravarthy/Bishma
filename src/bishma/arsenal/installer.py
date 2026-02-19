"""Arsenal Installer — Installs missing tools with user approval.

Every installation requires explicit user consent. No silent installs.
"""

from __future__ import annotations

import subprocess

from bishma.state.models import InstallMethod, KaliTool
from bishma.utils import agent_log, console, error, info, success, warning


def _build_install_command(tool: KaliTool) -> str:
    """Build the install command for a tool."""
    if tool.install_command:
        return tool.install_command

    match tool.install_method:
        case InstallMethod.APT:
            pkg = tool.package_name or tool.name
            return f"sudo apt-get install -y {pkg}"
        case InstallMethod.PIP:
            return f"pip3 install {tool.package_name or tool.name}"
        case InstallMethod.PIPX:
            return f"pipx install {tool.package_name or tool.name}"
        case InstallMethod.GO:
            return f"go install {tool.package_name}@latest"
        case InstallMethod.GIT:
            return f"git clone {tool.package_name} /opt/{tool.name}"
        case InstallMethod.CARGO:
            return f"cargo install {tool.package_name or tool.name}"
        case _:
            return f"# Manual install required for {tool.name}"


def request_install(tool: KaliTool) -> bool:
    """Request user approval to install a tool.

    Args:
        tool: The KaliTool to install.

    Returns:
        True if installed successfully, False if declined or failed.
    """
    install_cmd = _build_install_command(tool)

    console.print(f"\n  ⚒️  [bold yellow]TOOL INSTALL REQUEST[/bold yellow]")
    console.print(f"     Tool:     [bold]{tool.name}[/bold]")
    console.print(f"     Category: {tool.category.value}")
    console.print(f"     Purpose:  {tool.description}")
    console.print(f"     Method:   {tool.install_method.value}")
    console.print(f"     Command:  [cyan]{install_cmd}[/cyan]")

    if tool.mitre_techniques:
        console.print(f"     MITRE:    {', '.join(tool.mitre_techniques)}")

    response = console.input("\n     [bold]Install? (y/n): [/bold]").strip().lower()

    if response not in ("y", "yes"):
        info(f"Skipped installing {tool.name}")
        return False

    agent_log("parashurama", f"Installing {tool.name}...")

    try:
        result = subprocess.run(
            install_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=300,
        )

        if result.returncode == 0:
            tool.installed = True
            success(f"Installed {tool.name}")
            return True
        else:
            error(f"Failed to install {tool.name}: {result.stderr[:200]}")
            return False

    except subprocess.TimeoutExpired:
        error(f"Install timeout for {tool.name}")
        return False
    except Exception as e:
        error(f"Install error for {tool.name}: {e}")
        return False


def ensure_tool(tool_name: str, registry_tools: list[KaliTool]) -> KaliTool | None:
    """Ensure a tool is available, requesting install if needed.

    Args:
        tool_name: Name of the tool needed.
        registry_tools: List of all known tools.

    Returns:
        The KaliTool if available/installed, None if unavailable.
    """
    for tool in registry_tools:
        if tool.name == tool_name:
            if tool.installed:
                return tool

            warning(f"Tool '{tool_name}' not installed")
            if request_install(tool):
                return tool
            return None

    warning(f"Tool '{tool_name}' not in known tools database")
    return None
