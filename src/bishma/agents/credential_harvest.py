"""⚡ Arjuna — The Supreme Archer (Credential Harvest Agent).

Arjuna never missed his target. This agent precisely extracts
credentials: AS-REP roasting, Kerberoasting, password spraying,
hash extraction, and NTLM relay attacks.
"""

from __future__ import annotations

from bishma.state.models import BishmaState, CompromisedAccount, Credential
from bishma.utils import agent_log, phase_log


SYSTEM_PROMPT = """You are Arjuna, the Credential Harvesting Expert.
Your arrows never miss — you extract credentials with surgical precision.

APT Actor: {actor_name} | Noise: {noise_level}

Domain: {domain_name}
Known users: {known_users}
Kerberoastable accounts: {kerberoastable}
AS-REP roastable accounts: {asrep_roastable}
Available tools: {available_tools}
Already captured credentials: {existing_creds}

Your techniques (ordered by stealth):
1. AS-REP Roasting — request TGT for accounts without pre-auth (Low detection)
2. Kerberoasting — request service tickets for SPN accounts (Medium detection)
3. Password spraying — try common passwords across users (Medium detection)
4. NTLM relay / Responder — capture NTLMv2 hashes (Medium-High detection)
5. LSASS credential dumping — extract from memory (High detection, Critical value)

Known lab password pattern: {password_hint}

For LOW noise: AS-REP first, then targeted Kerberoast
For MEDIUM: Kerberoast + password spray
For HIGH: All techniques including Responder

Return ONLY the next command. No explanation.
Use impacket tools preferred: impacket-GetNPUsers, impacket-GetUserSPNs
"""


def build_credential_prompt(state: BishmaState, available_tools: list[str]) -> str:
    """Build the LLM prompt for credential harvesting."""
    actor = state.actor_profile

    kerberoastable = [u.username for u in state.discovered_users if u.kerberoastable]
    asrep = [u.username for u in state.discovered_users if u.asrep_roastable]
    existing = [f"{c.domain}\\{c.username} ({c.credential_type})" for c in state.credentials]

    return SYSTEM_PROMPT.format(
        actor_name=actor.name or state.apt_actor,
        noise_level=actor.behavior.noise_level if actor.behavior else "medium",
        domain_name=state.domain_info.domain_name or "Unknown",
        known_users=", ".join(u.username for u in state.discovered_users[:20]),
        kerberoastable=", ".join(kerberoastable) if kerberoastable else "None found yet",
        asrep_roastable=", ".join(asrep) if asrep else "None found yet",
        available_tools=", ".join(available_tools),
        existing_creds=", ".join(existing) if existing else "None yet",
        password_hint="Password@1 pattern observed",
    )


def parse_credential_output(output: str, state: BishmaState) -> BishmaState:
    """Parse Impacket/hashcat output to extract credentials."""
    lines = output.split("\n")

    for line in lines:
        # Kerberoast hash detection
        if "$krb5tgs$" in line:
            parts = line.split("$")
            if len(parts) >= 4:
                # Extract username from Kerberos hash
                username = parts[3].split("@")[0] if "@" in parts[3] else parts[3]
                if not any(c.username == username and c.credential_type == "krb5tgs_hash"
                           for c in state.credentials):
                    state.credentials.append(
                        Credential(
                            username=username,
                            domain=state.domain_info.domain_name,
                            credential_type="krb5tgs_hash",
                            value=line[:50] + "...",
                            source="Kerberoasting (Arjuna)",
                            obtained_by="Arjuna",
                        )
                    )

        # AS-REP hash detection
        if "$krb5asrep$" in line:
            parts = line.split("$")
            if len(parts) >= 4:
                username = parts[3].split("@")[0] if "@" in parts[3] else ""
                if username and not any(
                    c.username == username and c.credential_type == "krb5asrep_hash"
                    for c in state.credentials
                ):
                    state.credentials.append(
                        Credential(
                            username=username,
                            domain=state.domain_info.domain_name,
                            credential_type="krb5asrep_hash",
                            value=line[:50] + "...",
                            source="AS-REP Roasting (Arjuna)",
                            obtained_by="Arjuna",
                        )
                    )

        # Cracked password detection from hashcat/john
        if ":" in line and ("Session" not in line and "Status" not in line):
            parts = line.split(":")
            if len(parts) == 2 and len(parts[1]) > 2 and len(parts[1]) < 50:
                # Potential cracked hash:password pair
                pass  # Handled by explicit crack result parsing

    return state


def run_credential_harvest(state: BishmaState) -> BishmaState:
    """Execute the credential harvesting phase.

    LangGraph node function for Arjuna.
    """
    phase_log("Credential Harvest — Arjuna Draws His Bow")
    agent_log("arjuna", "Targeting credentials with precision...")

    state.current_phase = "credential_access"

    # Parse credential results
    for entry in state.command_log:
        if entry.agent == "Arjuna" and entry.success and entry.result:
            state = parse_credential_output(entry.result, state)

    # Track compromised accounts
    for cred in state.credentials:
        if cred.cracked and not any(
            ca.username == cred.username for ca in state.compromised_accounts
        ):
            state.compromised_accounts.append(
                CompromisedAccount(
                    username=cred.username,
                    domain=cred.domain,
                    privilege_level=cred.privilege_level,
                    method=cred.source,
                    agent_responsible="Arjuna",
                    credentials=[cred],
                )
            )

    agent_log(
        "arjuna",
        f"Arrows fired: {len(state.credentials)} credentials captured, "
        f"{len(state.compromised_accounts)} accounts compromised",
    )

    return state
