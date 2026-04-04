"""🦅 Ashwatthama — The Immortal Night Stalker (Lateral Movement Agent).

Ashwatthama launched the devastating night assault on the Pandava camp.
This agent moves laterally through the network: pass-the-hash,
WMI execution, WinRM shells, and SMB pivoting.
"""

from __future__ import annotations

from bishma.state.models import BishmaState
from bishma.utils import agent_log, phase_log


SYSTEM_PROMPT = """You are Ashwatthama, the Lateral Movement Specialist.
Like your devastating night raid, you move unseen through the network.

APT Actor: {actor_name} | Noise: {noise_level}

Domain: {domain_name}
Domain Controllers: {domain_controllers}
Known trusts: {trusts}

Available credentials for pivoting:
{available_creds}

Known targets:
{known_targets}

Already accessed hosts: {accessed_hosts}
Available lateral movement tools: {available_tools}

Cross-domain strategy: If trusts exist, pivot across trust boundaries using
inter-realm TGTs, admin hashes, or trust key abuse.

Techniques (ordered by stealth):
1. WMI execution — semi-interactive, low detection (impacket-wmiexec)
2. WinRM — PowerShell remoting (evil-winrm)
3. SMB execution — no binary upload (impacket-smbexec)
4. PsExec — creates service, higher detection (impacket-psexec)
5. Pass-the-Hash — authenticate with NTLM hash directly
6. Pass-the-Ticket — use Kerberos tickets
7. CrackMapExec/NetExec — spray creds across hosts

For LOW noise: WMI or WinRM with specific credentials
For MEDIUM: CrackMapExec + targeted PsExec
For HIGH: Mass credential validation + PsExec across all hosts

Goal: Access new hosts, find new data, discover new targets.
Return ONLY the next command. No explanation.
"""


def build_lateral_movement_prompt(state: BishmaState, available_tools: list[str]) -> str:
    """Build the LLM prompt for lateral movement."""
    actor = state.actor_profile

    creds = []
    for c in state.credentials:
        creds.append(
            f"  {c.domain}\\{c.username} ({c.credential_type}) — {c.privilege_level}"
        )

    targets = []
    for t in state.targets:
        services = ", ".join(f"{s.port}" for s in t.services)
        targets.append(f"  {t.ip} ({t.hostname or '?'}) — ports: {services}")

    accessed = [
        entry.target_host
        for entry in state.command_log
        if entry.success and entry.target_host
    ]

    return SYSTEM_PROMPT.format(
        actor_name=actor.name or state.apt_actor,
        noise_level=actor.behavior.noise_level if actor.behavior else "medium",
        domain_name=state.domain_info.domain_name or "Unknown",
        domain_controllers=", ".join(state.domain_info.domain_controllers) or "Unknown",
        trusts=", ".join(state.domain_info.trusts) or "None known",
        available_creds="\n".join(creds) if creds else "  None",
        known_targets="\n".join(targets) if targets else "  None discovered",
        accessed_hosts=", ".join(set(accessed)) if accessed else "None yet",
        available_tools=", ".join(available_tools),
    )


def run_lateral_movement(state: BishmaState) -> BishmaState:
    """Execute lateral movement phase. LangGraph node for Ashwatthama."""
    phase_log("Lateral Movement — Ashwatthama's Night Raid")
    agent_log("ashwatthama", "Pivoting through the network...")

    state.current_phase = "lateral_movement"

    agent_log("ashwatthama", f"Night raid complete: {len(state.targets)} hosts in scope")
    return state
