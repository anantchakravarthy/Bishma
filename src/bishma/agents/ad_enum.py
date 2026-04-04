"""📜 Yudhishthira — The Righteous King (AD Enumeration Agent).

In the Mahabharata, Yudhishthira was the wisest of the Pandavas,
who mapped every alliance and weakness in the Kaurava court.
This agent maps Active Directory: domains, users, groups,
trusts, delegations, SPNs, and misconfigurations.
"""

from __future__ import annotations

from bishma.state.models import ADUser, BishmaState, DomainInfo
from bishma.utils import agent_log, phase_log


SYSTEM_PROMPT = """You are Yudhishthira, the Active Directory Enumeration Expert.
Your role is to map the entire AD environment and find misconfigurations.

APT Actor: {actor_name} | Noise: {noise_level}

Known domain: {domain_name}
Domain Controllers: {domain_controllers}
Known trusts: {trusts}
Known targets:
{targets}
Known credentials: {creds}
Available AD tools: {available_tools}

Your objectives:
1. Enumerate the domain: name, forest, functional level, trusts
2. Enumerate users: find accounts with SPNs (Kerberoastable), no pre-auth (AS-REP)
3. Enumerate groups: Domain Admins, Enterprise Admins, privileged groups
4. Find delegation: constrained/unconstrained delegation configurations
5. Enumerate shares, GPOs, ACLs for misconfigurations
6. Run BloodHound collection if available

For LOW noise: Use LDAP queries (ldapsearch), targeted windapsearch
For MEDIUM noise: enum4linux-ng, ldapdomaindump
For HIGH noise: Full BloodHound collection, aggressive enumeration

Return ONLY the next command. No explanation.
"""


def build_ad_enum_prompt(state: BishmaState, available_tools: list[str]) -> str:
    """Build the LLM prompt for AD enumeration."""
    actor = state.actor_profile
    targets_str = ", ".join(t.ip for t in state.targets)
    creds_str = ", ".join(
        f"{c.domain}\\{c.username}" for c in state.credentials
    ) if state.credentials else "No credentials yet"

    target_lines = []
    for t in state.targets:
        services = ", ".join(f"{s.port}/{s.service_name}" for s in t.services)
        target_lines.append(
            f"  {t.ip} ({t.hostname or 'unknown'}) — role: {t.role or 'unknown'}, "
            f"services: {services or 'not scanned'}"
        )

    return SYSTEM_PROMPT.format(
        actor_name=actor.name or state.apt_actor,
        noise_level=actor.behavior.noise_level if actor.behavior else "medium",
        domain_name=state.domain_info.domain_name or "Unknown",
        domain_controllers=", ".join(state.domain_info.domain_controllers) or "Unknown",
        trusts=", ".join(state.domain_info.trusts) or "None known",
        targets="\n".join(target_lines) if target_lines else "No targets",
        creds=creds_str,
        available_tools=", ".join(available_tools),
    )


def parse_ldap_output(output: str, state: BishmaState) -> BishmaState:
    """Parse LDAP / enum4linux output to extract AD information."""
    lines = output.split("\n")

    for line in lines:
        lower = line.lower()

        # Domain detection
        if "domain name" in lower or "domain:" in lower:
            parts = line.split(":", 1)
            if len(parts) > 1:
                domain = parts[1].strip()
                if domain and not state.domain_info.domain_name:
                    state.domain_info.domain_name = domain

        # User detection from various tools
        if "samaccountname" in lower:
            parts = line.split(":", 1)
            if len(parts) > 1:
                username = parts[1].strip()
                if username and not any(u.username == username for u in state.discovered_users):
                    user = ADUser(username=username)

                    # Check for interesting attributes in context
                    if "serviceprincipalname" in output.lower():
                        user.kerberoastable = True
                    if "dont_req_preauth" in output.lower():
                        user.asrep_roastable = True

                    state.discovered_users.append(user)

    return state


def run_ad_enum(state: BishmaState) -> BishmaState:
    """Execute the AD enumeration phase.

    LangGraph node function for Yudhishthira.
    """
    phase_log("AD Enumeration — Yudhishthira Maps the Kingdom")
    agent_log("yudhishthira", "Mapping the Active Directory domain...")

    state.current_phase = "ad_enumeration"

    # Parse any AD enum results
    for entry in state.command_log:
        if entry.agent == "Yudhishthira" and entry.success and entry.result:
            state = parse_ldap_output(entry.result, state)

    # Log findings
    kerberoastable = sum(1 for u in state.discovered_users if u.kerberoastable)
    asrep = sum(1 for u in state.discovered_users if u.asrep_roastable)
    agent_log(
        "yudhishthira",
        f"Domain mapped: {len(state.discovered_users)} users, "
        f"{kerberoastable} Kerberoastable, {asrep} AS-REP roastable",
    )

    return state
