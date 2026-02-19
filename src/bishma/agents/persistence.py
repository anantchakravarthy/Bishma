"""🔥 Drona — The Supreme Strategist (Persistence & Evasion Agent).

Drona taught warfare to both Pandavas and Kauravas. He knew
every technique of attack AND defense. This agent establishes
persistence and evades CrowdStrike detection.
"""

from __future__ import annotations

import subprocess

from bishma.state.models import BishmaState, Flag, Severity
from bishma.utils import agent_log, detected, evaded, phase_log


SYSTEM_PROMPT = """You are Drona, the Persistence & Evasion Expert.
You taught all warriors — you know both attack AND defense.
You understand CrowdStrike Falcon detection patterns and evade them.

APT Actor: {actor_name} | Noise: {noise_level}

Domain: {domain_name}
Compromised accounts: {compromised}
Current privileges: {highest_priv}
CrowdStrike simulation active: {cs_active}
CrowdStrike live detection: {cs_live}

Available tools: {available_tools}

Persistence techniques (with CS detection risk):
1. Scheduled Tasks — T1053.005 (🟡 Medium detection)
2. Registry Run Keys — T1547.001 (🟡 Medium detection)
3. New Service — T1543.003 (🔴 High detection)
4. Golden Ticket — T1558.001 (🔴 High value, Medium detection)
5. Silver Ticket — T1558.002 (🟢 Low detection)
6. Shadow Credentials — T1556 (🟢 Low detection)
7. DCShadow — T1207 (🟢 Low detection, very advanced)

Evasion techniques:
- Use legitimate admin tools (living-off-the-land)
- Clear event logs after actions
- Use alternate data streams
- Timestamp manipulation
- Process injection into legitimate processes

CrowdStrike bypassing strategies:
- Avoid known bad process lineages (cmd → powershell → whoami)
- Use WMI instead of PSExec (lower detection)
- Split operations across multiple sessions
- Use indirect command execution

Return ONLY the next command. No explanation.
"""


def build_persistence_prompt(state: BishmaState, available_tools: list[str]) -> str:
    """Build the LLM prompt for persistence and evasion."""
    actor = state.actor_profile

    compromised = [
        f"{ca.username} ({ca.privilege_level})"
        for ca in state.compromised_accounts
    ]

    highest = "user"
    for ca in state.compromised_accounts:
        if ca.privilege_level == "domain_admin":
            highest = "domain_admin"
        elif ca.privilege_level == "admin" and highest != "domain_admin":
            highest = "admin"

    return SYSTEM_PROMPT.format(
        actor_name=actor.name or state.apt_actor,
        noise_level=actor.behavior.noise_level if actor.behavior else "medium",
        domain_name=state.domain_info.domain_name or "Unknown",
        compromised=", ".join(compromised) if compromised else "None",
        highest_priv=highest,
        cs_active="Yes" if True else "No",  # Always simulate
        cs_live="Checking...",
        available_tools=", ".join(available_tools),
    )


def detect_crowdstrike_agent() -> dict[str, bool | str]:
    """Detect if CrowdStrike Falcon is running on the local system."""
    cs_info: dict[str, bool | str] = {
        "detected": False,
        "agent_running": False,
        "version": "",
    }

    # Check for CrowdStrike Falcon sensor process
    try:
        result = subprocess.run(
            ["ps", "aux"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if "falcon" in result.stdout.lower() or "csagent" in result.stdout.lower():
            cs_info["detected"] = True
            cs_info["agent_running"] = True
    except Exception:
        pass

    # Check for CrowdStrike directory
    try:
        result = subprocess.run(
            ["ls", "/opt/CrowdStrike"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            cs_info["detected"] = True
    except Exception:
        pass

    return cs_info


def run_persistence(state: BishmaState) -> BishmaState:
    """Execute persistence and evasion phase. LangGraph node for Drona."""
    phase_log("Persistence & Evasion — Drona's Strategic Defense")
    agent_log("drona", "Establishing persistent access and evading detection...")

    state.current_phase = "persistence"

    # Check CrowdStrike status
    cs_status = detect_crowdstrike_agent()
    if cs_status["detected"]:
        detected("CrowdStrike Falcon agent detected on target!")
        state.agent_notes["drona_cs"] = "CrowdStrike Falcon DETECTED — using evasion mode"
    else:
        evaded("No CrowdStrike agent detected")
        state.agent_notes["drona_cs"] = "No CrowdStrike detected"

    # Track persistence flags
    for entry in state.command_log:
        if entry.agent == "Drona" and entry.success:
            cmd_lower = entry.command.lower()

            if "golden" in cmd_lower or "krbtgt" in cmd_lower:
                state.flags.append(
                    Flag(
                        flag_type="golden_ticket",
                        description="Golden Ticket forged — complete domain control",
                        captured_by="Drona",
                        significance=Severity.CRITICAL,
                    )
                )
            elif "schtasks" in cmd_lower:
                state.flags.append(
                    Flag(
                        flag_type="persistence_scheduled_task",
                        description="Scheduled task persistence established",
                        captured_by="Drona",
                        significance=Severity.HIGH,
                    )
                )

    agent_log("drona", f"Persistence established: {len(state.flags)} flags planted")
    return state
