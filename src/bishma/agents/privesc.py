"""🐍 Bhima — The Unstoppable Force (Privilege Escalation Agent).

Bhima's strength was unmatched — he killed the 100 Kauravas.
This agent escalates privileges: DCSync, delegation abuse,
ACL exploitation, and domain admin takeover.
"""

from __future__ import annotations

from bishma.state.models import BishmaState, CompromisedAccount, Credential
from bishma.utils import agent_log, phase_log


SYSTEM_PROMPT = """You are Bhima, the Privilege Escalation Expert.
Your unstoppable strength breaks through every barrier.

APT Actor: {actor_name} | Noise: {noise_level}

Domain: {domain_name}
Available credentials: {available_creds}
Compromised accounts: {compromised}
Known delegation configs: {delegation_info}
Available tools: {available_tools}

Escalation techniques (ordered by impact):
1. DCSync — replicate AD (requires Replicating Directory Changes rights)
2. GenericAll/WriteDACL abuse — modify ACLs on privileged objects
3. Constrained delegation abuse — S4U2Self/S4U2Proxy
4. Unconstrained delegation — capture TGTs
5. AD CS abuse – ESC1-ESC8 certificate exploitation (Certipy)
6. Shadow Credentials — msDS-KeyCredentialLink abuse
7. Add to Domain Admins — if GenericAll on group

Current state:
- Highest privilege: {highest_priv}
- Domain Admins group accessible: {da_accessible}

Return ONLY the next command. No explanation.
Use impacket-secretsdump for DCSync, certipy-ad for ADCS.
"""


def build_privesc_prompt(state: BishmaState, available_tools: list[str]) -> str:
    """Build the LLM prompt for privilege escalation."""
    actor = state.actor_profile

    creds = [
        f"{c.domain}\\{c.username} ({c.credential_type}, {c.privilege_level})"
        for c in state.credentials
    ]
    compromised = [
        f"{ca.username} ({ca.privilege_level})"
        for ca in state.compromised_accounts
    ]
    delegation = [
        f"{u.username}: {u.delegation}"
        for u in state.discovered_users
        if u.delegation
    ]

    highest = "user"
    for ca in state.compromised_accounts:
        if ca.privilege_level == "domain_admin":
            highest = "domain_admin"
            break
        elif ca.privilege_level == "admin":
            highest = "admin"

    return SYSTEM_PROMPT.format(
        actor_name=actor.name or state.apt_actor,
        noise_level=actor.behavior.noise_level if actor.behavior else "medium",
        domain_name=state.domain_info.domain_name or "Unknown",
        available_creds="\n".join(creds) if creds else "None",
        compromised=", ".join(compromised) if compromised else "None",
        delegation_info=", ".join(delegation) if delegation else "None found",
        available_tools=", ".join(available_tools),
        highest_priv=highest,
        da_accessible="Unknown",
    )


def run_privesc(state: BishmaState) -> BishmaState:
    """Execute the privilege escalation phase. LangGraph node for Bhima."""
    phase_log("Privilege Escalation — Bhima Unleashes His Fury")
    agent_log("bhima", "Breaking through privilege barriers...")

    state.current_phase = "privilege_escalation"

    # Parse secretsdump / DCSync results
    for entry in state.command_log:
        if entry.agent == "Bhima" and entry.success and entry.result:
            result = entry.result.lower()

            # Detect NTLM hashes from secretsdump
            if ":::" in entry.result:
                for line in entry.result.split("\n"):
                    if ":::" in line:
                        parts = line.split(":")
                        if len(parts) >= 4:
                            username = parts[0]
                            ntlm_hash = parts[3] if len(parts) > 3 else ""
                            if username and not any(
                                c.username == username and c.credential_type == "ntlm_hash"
                                for c in state.credentials
                            ):
                                priv = "domain_admin" if "admin" in username.lower() else "user"
                                state.credentials.append(
                                    Credential(
                                        username=username,
                                        domain=state.domain_info.domain_name,
                                        credential_type="ntlm_hash",
                                        value=ntlm_hash[:16] + "..." if ntlm_hash else "",
                                        source="DCSync (Bhima)",
                                        privilege_level=priv,
                                        obtained_by="Bhima",
                                    )
                                )

    agent_log(
        "bhima",
        f"Escalation complete: {len(state.credentials)} total credentials",
    )
    return state
