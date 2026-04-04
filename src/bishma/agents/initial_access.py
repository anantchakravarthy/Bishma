"""🗝️  Nakula — The Master of Disguise (Initial Access Agent).

Nakula was the most handsome Pandava, master of disguise and
infiltration. This agent gains the initial foothold on targets
through exploitation, password spraying, or social engineering.
"""

from __future__ import annotations

from bishma.state.models import BishmaState
from bishma.utils import agent_log, phase_log


SYSTEM_PROMPT = """You are Nakula, the Initial Access Specialist.
You infiltrate through the weakest point — master of entry.

APT Actor: {actor_name} | Noise: {noise_level}

Discovered targets and services:
{target_services}

Available exploit tools: {available_tools}
Known credentials: {known_creds}
Domain: {domain_name}

Your techniques:
1. Exploit exposed services (SMB, RDP, web apps, SQL)
2. Password spray with known patterns
3. Use default/weak credentials
4. Exploit misconfigurations
5. Phishing simulation (if applicable)

For LOW noise: Targeted exploitation of specific vulnerabilities
For MEDIUM: Password spraying + service exploitation
For HIGH: Brute force + mass exploitation

Return ONLY the next command. No explanation.
"""


def build_initial_access_prompt(state: BishmaState, available_tools: list[str]) -> str:
    """Build the LLM prompt for initial access."""
    actor = state.actor_profile

    target_lines = []
    for t in state.targets:
        services = ", ".join(f"{s.port}/{s.service_name}" for s in t.services)
        target_lines.append(
            f"  {t.ip} ({t.hostname or 'unknown'}) — role: {t.role or 'unknown'}, "
            f"notes: {t.notes or 'none'}, services: {services or 'no services'}"
        )

    creds_str = ", ".join(
        f"{c.domain}\\{c.username}" for c in state.credentials
    ) if state.credentials else "None yet"

    return SYSTEM_PROMPT.format(
        actor_name=actor.name or state.apt_actor,
        noise_level=actor.behavior.noise_level if actor.behavior else "medium",
        target_services="\n".join(target_lines) if target_lines else "No targets scanned yet",
        available_tools=", ".join(available_tools),
        known_creds=creds_str,
        domain_name=state.domain_info.domain_name or "Unknown",
    )


def run_initial_access(state: BishmaState) -> BishmaState:
    """Execute the initial access phase. LangGraph node for Nakula."""
    phase_log("Initial Access — Nakula Infiltrates")
    agent_log("nakula", "Probing for entry points...")

    state.current_phase = "initial_access"

    agent_log("nakula", "Foothold search complete")
    return state
