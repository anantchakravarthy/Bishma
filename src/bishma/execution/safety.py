"""Safety Guardrails — Command allowlist/blocklist and sanity checks.

Prevents catastrophic commands from ever reaching execution.
"""

from __future__ import annotations

import re

from bishma.utils import error


# Commands that should NEVER be executed, even in a lab
BLOCKLIST_PATTERNS: list[str] = [
    r"rm\s+-rf\s+/\s*$",          # rm -rf /
    r"rm\s+-rf\s+/\*",            # rm -rf /*
    r"mkfs\.",                     # Format filesystems
    r"dd\s+if=.*of=/dev/sd",      # Overwrite disks
    r":(){ :\|:& };:",           # Fork bomb
    r"chmod\s+-R\s+777\s+/",      # Chmod everything
    r"curl.*\|\s*bash",           # Pipe curl to bash (from internet)
    r"wget.*\|\s*bash",           # Pipe wget to bash
    r"shutdown\s",                 # Shutdown commands
    r"reboot\s*$",                 # Reboot
    r"init\s+0",                   # Halt
    r"halt\s*$",                   # Halt
]

# Techniques that require extra confirmation
HIGH_RISK_PATTERNS: list[str] = [
    r"secretsdump",               # DCSync — extracts all creds
    r"mimikatz",                  # Credential dumping
    r"golden.*ticket",            # Golden ticket
    r"dcsync",                    # DCSync explicitly
    r"krbtgt",                    # Targeting krbtgt
    r"Add-DomainGroupMember",     # Adding to domain groups
    r"net\s+localgroup\s+admin",  # Adding local admin
    r"net\s+user\s+.*\/add",      # Creating users
    r"schtasks\s+/create",        # Creating scheduled tasks
    r"reg\s+add.*Run",            # Registry run keys
]

# Only allow commands targeting these private IP ranges
LAB_IP_RANGES: list[str] = [
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}",
    r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}",
    r"192\.168\.\d{1,3}\.\d{1,3}",
    r"127\.0\.0\.1",
    r"localhost",
]



def check_blocklist(command: str) -> tuple[bool, str]:
    """Check if a command matches the blocklist.

    Returns:
        (is_safe, reason) — True if safe, False if blocked.
    """
    for pattern in BLOCKLIST_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            reason = f"BLOCKED: matches dangerous pattern '{pattern}'"
            error(reason)
            return False, reason

    return True, ""


def check_high_risk(command: str) -> bool:
    """Check if a command is high-risk (extra confirmation needed).

    Returns:
        True if command is high-risk.
    """
    for pattern in HIGH_RISK_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            return True
    return False


def validate_lab_target(command: str) -> tuple[bool, str]:
    """Validate that command targets only lab IP ranges.

    Returns:
        (is_valid, reason)
    """
    # Extract IP-like patterns from command
    ip_pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    found_ips = re.findall(ip_pattern, command)

    if not found_ips:
        # No IPs found — could be hostname-based, allow it
        return True, ""

    for ip in found_ips:
        is_lab = any(re.match(pattern, ip) for pattern in LAB_IP_RANGES)
        if not is_lab:
            reason = f"IP {ip} is not in a private/lab range — BLOCKED"
            error(reason)
            return False, reason

    return True, ""


def safety_check(command: str) -> tuple[bool, str]:
    """Run all safety checks on a command.

    Returns:
        (is_safe, reason) — True if command passes all checks.
    """
    # Check blocklist
    safe, reason = check_blocklist(command)
    if not safe:
        return False, reason

    # Check lab targets
    valid, reason = validate_lab_target(command)
    if not valid:
        return False, reason

    return True, ""
