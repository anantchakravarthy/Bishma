"""🔭 Sahadeva — The Astrologer-Seer (Reconnaissance Agent).

In the Mahabharata, Sahadeva could see the future and past.
This agent sees the entire network landscape: hosts, ports,
services, and attack surfaces.
"""

from __future__ import annotations

from bishma.state.models import BishmaState, CommandEntry, Service, Target
from bishma.utils import agent_log, phase_log


SYSTEM_PROMPT = """You are Sahadeva, the Reconnaissance Expert of the Bishma red team.
Your role is to discover the target environment through network scanning and enumeration.

You are simulating the APT actor: {actor_name} ({actor_aliases})
Noise level: {noise_level} | Dwell time: {dwell_time}

Available targets:
{targets}

Known domain context:
  Domain: {domain_name}
  Domain Controllers: {domain_controllers}
  Known trusts: {trusts}

Campaign objectives:
{objectives}

Available recon tools: {available_tools}

Your objectives:
1. Discover live hosts and open ports
2. Enumerate services and versions
3. Identify operating systems
4. Find exposed AD services (LDAP/389, Kerberos/88, SMB/445, DNS/53)
5. Note potential entry points

Based on the actor's noise level:
- LOW noise: Use targeted nmap scans with timing templates T1-T2, scan specific ports
- MEDIUM noise: Standard nmap scan with version detection
- HIGH noise: Aggressive scanning with masscan + nmap

Return ONLY the next command to execute. No explanation.
Focus on one command at a time. Return the exact command string.
"""


def build_recon_prompt(state: BishmaState, available_tools: list[str]) -> str:
    """Build the LLM prompt for reconnaissance."""
    actor = state.actor_profile

    target_lines = []
    for t in state.targets:
        services = ", ".join(f"{s.port}/{s.service_name}" for s in t.services)
        target_lines.append(
            f"  {t.ip} ({t.hostname or 'unknown'}) — role: {t.role or 'unknown'}, "
            f"notes: {t.notes or 'none'}, services: {services or 'not scanned yet'}"
        )
    targets_str = "\n".join(target_lines) if target_lines else "No targets defined"

    objectives_str = "\n".join(f"  - {o}" for o in state.objectives) if state.objectives else "  General reconnaissance"

    return SYSTEM_PROMPT.format(
        actor_name=actor.name or state.apt_actor,
        actor_aliases=", ".join(actor.aliases) if actor.aliases else "N/A",
        noise_level=actor.behavior.noise_level if actor.behavior else "medium",
        dwell_time=actor.behavior.dwell_time if actor.behavior else "medium",
        targets=targets_str,
        domain_name=state.domain_info.domain_name or "Unknown",
        domain_controllers=", ".join(state.domain_info.domain_controllers) or "Unknown",
        trusts=", ".join(state.domain_info.trusts) or "None known",
        objectives=objectives_str,
        available_tools=", ".join(available_tools),
    )


def parse_nmap_output(output: str, state: BishmaState) -> BishmaState:
    """Parse nmap output and update state with discovered services."""
    lines = output.split("\n")
    current_host = ""

    for line in lines:
        # Detect host
        if "Nmap scan report for" in line:
            parts = line.split()
            current_host = parts[-1].strip("()")

        # Detect open port
        if "/tcp" in line and "open" in line:
            parts = line.split()
            if len(parts) >= 3:
                port_proto = parts[0].split("/")
                port = int(port_proto[0])
                service_name = parts[2] if len(parts) > 2 else ""
                version = " ".join(parts[3:]) if len(parts) > 3 else ""

                service = Service(
                    port=port,
                    protocol="tcp",
                    service_name=service_name,
                    version=version,
                )

                # Update or create target
                target_found = False
                for target in state.targets:
                    if target.ip == current_host or target.hostname == current_host:
                        target.services.append(service)
                        target_found = True
                        break

                if not target_found and current_host:
                    state.targets.append(
                        Target(ip=current_host, services=[service])
                    )

    return state


def run_recon(state: BishmaState) -> BishmaState:
    """Execute the reconnaissance phase.

    This is the LangGraph node function for Sahadeva.
    The actual LLM call and command execution happen in the orchestrator.
    This function prepares prompts and processes results.
    """
    phase_log("Reconnaissance — Sahadeva Surveys the Battlefield")
    agent_log("sahadeva", "Scanning the horizon for targets...")

    state.current_phase = "reconnaissance"

    # Parse any recon results from command log
    for entry in state.command_log:
        if entry.agent == "Sahadeva" and entry.success and entry.result:
            if "nmap" in entry.command.lower():
                state = parse_nmap_output(entry.result, state)

    # Log summary
    total_services = sum(len(t.services) for t in state.targets)
    agent_log(
        "sahadeva",
        f"Battlefield surveyed: {len(state.targets)} hosts, {total_services} services found",
    )

    return state
