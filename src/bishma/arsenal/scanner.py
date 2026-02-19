"""Arsenal Scanner — Discovers tools installed on the Kali box.

Parashurama's eyes: scans the system to build a complete
inventory of available offensive tools.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
from datetime import datetime

from bishma.state.models import KaliTool, ToolRegistry
from bishma.utils import agent_log, info, warning


def _run_silent(cmd: list[str], timeout: int = 10) -> str:
    """Run a command silently, return stdout or empty string."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout.strip()
    except Exception:
        return ""


def _check_binary(name: str) -> str | None:
    """Check if a binary exists on PATH, return path or None."""
    return shutil.which(name)


def _get_kali_version() -> str:
    """Detect Kali Linux version."""
    release = _run_silent(["cat", "/etc/os-release"])
    if "kali" in release.lower():
        for line in release.splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip('"')
    return f"{platform.system()} {platform.release()}"


def _get_installed_packages() -> set[str]:
    """Get set of installed apt packages."""
    output = _run_silent(["dpkg", "--get-selections"])
    packages = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "install":
            packages.add(parts[0].lower())
    return packages


def _get_pip_packages() -> set[str]:
    """Get set of installed pip packages."""
    output = _run_silent(["pip3", "list", "--format=columns"])
    packages = set()
    for line in output.splitlines()[2:]:  # Skip header
        parts = line.split()
        if parts:
            packages.add(parts[0].lower())
    return packages


def scan_tools(known_tools: list[KaliTool]) -> ToolRegistry:
    """Scan the system for installed offensive tools.

    Args:
        known_tools: List of KaliTool definitions from known_tools.yaml.

    Returns:
        ToolRegistry with installed status updated.
    """
    agent_log("parashurama", "Scanning arsenal — inventorying all weapons...")

    kali_version = _get_kali_version()
    info(f"System: {kali_version}")

    # Get installed packages for faster lookup
    apt_packages = _get_installed_packages()
    pip_packages = _get_pip_packages()

    installed_count = 0
    missing_critical = []

    for tool in known_tools:
        # Check binary on PATH
        binary_path = _check_binary(tool.name)
        if binary_path:
            tool.installed = True
            tool.binary_path = binary_path
            installed_count += 1
            continue

        # Check by package name in apt
        if tool.package_name and tool.package_name.lower() in apt_packages:
            tool.installed = True
            installed_count += 1
            continue

        # Check by package in pip
        if tool.install_method.value == "pip" and tool.name.lower() in pip_packages:
            tool.installed = True
            installed_count += 1
            continue

        # Check common paths
        common_paths = [
            f"/usr/bin/{tool.name}",
            f"/usr/sbin/{tool.name}",
            f"/usr/share/{tool.name}",
            f"/opt/{tool.name}",
            f"/usr/local/bin/{tool.name}",
        ]
        for path in common_paths:
            check = _run_silent(["test", "-e", path])
            if _run_silent(["ls", path]):
                tool.installed = True
                tool.binary_path = path
                installed_count += 1
                break

        if not tool.installed and tool.detection_risk.value in ("Critical", "High"):
            missing_critical.append(tool.name)

    agent_log(
        "parashurama",
        f"Arsenal scan complete: {installed_count}/{len(known_tools)} tools available",
    )

    if missing_critical:
        warning(f"Missing critical tools: {', '.join(missing_critical[:10])}")

    return ToolRegistry(
        scan_timestamp=datetime.utcnow().isoformat(),
        kali_version=kali_version,
        tools=known_tools,
        missing_critical=missing_critical,
    )
