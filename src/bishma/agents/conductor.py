"""Bhishma — The Grand Conductor.

In the Mahabharata, Bhishma was the supreme commander who directed
the entire Kaurava army. He knew every warrior's strengths, read the
battlefield in real-time, and adapted his strategy turn by turn.

This module implements Bhishma as an LLM-driven conductor that:
  1. Assesses the battlefield (current state)
  2. Thinks about what needs to happen next
  3. Issues specific orders to individual agents
  4. Reads their reports (turn histories)
  5. Adapts strategy based on what worked and what failed
  6. Loops until the campaign is complete or time runs out

This is NOT a fixed graph. Bhishma THINKS and DECIDES.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import TYPE_CHECKING

from bishma.agents.react_loop import build_state_summary, react_loop
from bishma.state.models import (
    BishmaState,
    ConductorOrder,
    Objective,
    ObjectiveStatus,
)
from bishma.utils import agent_log, console, phase_log

if TYPE_CHECKING:
    from langchain_core.language_models import BaseChatModel

    from bishma.execution.executor import CommandExecutor


# ─── Agent Registry ────────────────────────────────────────────────

AGENT_ROSTER = {
    "sahadeva": {
        "name": "Sahadeva",
        "codename": "sahadeva",
        "role": "Reconnaissance Expert",
        "capabilities": [
            "Network scanning (nmap, masscan)",
            "Port/service enumeration",
            "OS fingerprinting",
            "Service version detection",
        ],
        "phase": "reconnaissance",
    },
    "yudhishthira": {
        "name": "Yudhishthira",
        "codename": "yudhishthira",
        "role": "AD Enumeration Expert",
        "capabilities": [
            "LDAP domain enumeration",
            "User/group/SPN/delegation discovery",
            "Trust enumeration",
            "BloodHound collection",
            "ACL/GPO analysis",
        ],
        "phase": "ad_enumeration",
    },
    "nakula": {
        "name": "Nakula",
        "codename": "nakula",
        "role": "Initial Access Specialist",
        "capabilities": [
            "Password spraying",
            "Service exploitation",
            "Default credential testing",
            "Phishing simulation",
        ],
        "phase": "initial_access",
    },
    "arjuna": {
        "name": "Arjuna",
        "codename": "arjuna",
        "role": "Credential Harvesting Expert",
        "capabilities": [
            "AS-REP Roasting",
            "Kerberoasting",
            "NTLM relay/capture",
            "Password cracking",
            "LSASS dumping",
        ],
        "phase": "credential_access",
    },
    "bhima": {
        "name": "Bhima",
        "codename": "bhima",
        "role": "Privilege Escalation Expert",
        "capabilities": [
            "DCSync",
            "WriteDACL/GenericAll abuse",
            "Constrained/unconstrained delegation abuse",
            "ADCS exploitation (Certipy)",
            "Shadow credentials",
            "NTDS.dit extraction",
        ],
        "phase": "privilege_escalation",
    },
    "ashwatthama": {
        "name": "Ashwatthama",
        "codename": "ashwatthama",
        "role": "Lateral Movement Specialist",
        "capabilities": [
            "WinRM remoting",
            "Pass-the-Hash (PtH)",
            "Pass-the-Ticket (PtT)",
            "WMI execution",
            "PsExec/SmbExec",
            "Cross-domain trust pivoting",
        ],
        "phase": "lateral_movement",
    },
    "drona": {
        "name": "Drona",
        "codename": "drona",
        "role": "Persistence & Evasion Expert",
        "capabilities": [
            "Golden/Silver Ticket forging",
            "Scheduled task creation",
            "Registry run key persistence",
            "Event log clearing",
            "CrowdStrike evasion techniques",
        ],
        "phase": "persistence",
    },
    "sanjaya": {
        "name": "Sanjaya",
        "codename": "sanjaya",
        "role": "IR Report Generator",
        "capabilities": [
            "Kill chain timeline",
            "MITRE ATT&CK Navigator export",
            "IR training scorecard",
            "Defensive gap analysis",
        ],
        "phase": "reporting",
    },
}


# ─── Conductor System Prompt ───────────────────────────────────────

CONDUCTOR_PROMPT = """\
You are BHISHMA, the Grand Conductor of the Bishma red team operation.
Like the supreme commander of the Kaurava army, you direct the entire campaign.

You have these warriors at your command:
{agent_roster}

You are emulating: {actor_name} ({actor_aliases})
Noise level: {noise_level} | Sophistication: {sophistication}

═══ CAMPAIGN OBJECTIVES ═══
{objectives}

═══ CURRENT BATTLEFIELD STATE ═══
{state_summary}

═══ COMPLETED ORDERS & RESULTS ═══
{completed_orders}

═══ YOUR TASK ═══
Analyze the battlefield. Decide which agent to deploy next and give them
specific, actionable orders. Consider:
- What intelligence do we have? What's missing?
- Which targets are accessible via which channels?
- What credentials do we have and what can we do with them?
- What objectives remain?
- Did any previous orders fail? Why? How to adapt?

Respond with JSON:
{{
  "strategic_thinking": "Your high-level analysis of the current situation",
  "next_action": "deploy_agent | campaign_complete | abort",
  "agent": "sahadeva | yudhishthira | nakula | arjuna | bhima | ashwatthama | drona | sanjaya",
  "mission": "Specific, detailed orders for this agent. Include target IPs, credentials to use, techniques to try, and what success looks like.",
  "targets": ["list", "of", "target", "IPs"],
  "credentials_to_use": ["DOMAIN\\\\user:password"],
  "preferred_channel": "local | winrm | ldap | auto",
  "max_iterations": 8,
  "priority": "critical | high | normal",
  "reasoning_for_choice": "Why this agent and this mission right now"
}}

If the campaign is complete (all objectives met or sufficient compromise achieved):
{{
  "strategic_thinking": "Summary of what was accomplished",
  "next_action": "campaign_complete",
  "agent": "sanjaya",
  "mission": "Generate the final IR training report",
  "reasoning_for_choice": "All primary objectives achieved"
}}
"""


# ─── Agent System Prompts ──────────────────────────────────────────

AGENT_PROMPTS = {
    "sahadeva": """\
You are Sahadeva, the Reconnaissance Expert. You see everything on the network.
You are part of an APT emulation team led by Bhishma.

Your capabilities: Network scanning, port enumeration, service detection, OS fingerprinting.
Tools available: nmap, masscan, ping, Python socket scanning.

You execute commands locally on the attack machine. For nmap, use the full path
if needed: "/c/Program Files (x86)/Nmap/nmap.exe" on Windows.

Be methodical. Start broad, then focus on interesting findings.""",

    "yudhishthira": """\
You are Yudhishthira, the AD Enumeration Expert. You map every alliance and weakness.
You are part of an APT emulation team led by Bhishma.

Your capabilities: LDAP queries, user/group/SPN/trust enumeration, BloodHound collection.
Tools available: ldapsearch, impacket GetADUsers/GetUserSPNs/GetNPUsers, bloodhound-python, Python ldap3.

For impacket tools, use: "impacket-<tool>" or "python -m impacket.<tool>" if not on PATH.
You can also use the LDAP channel directly for AD queries.""",

    "arjuna": """\
You are Arjuna, the Credential Harvesting Expert. Your arrows never miss.
You are part of an APT emulation team led by Bhishma.

Your capabilities: AS-REP Roasting, Kerberoasting, password spraying, hash cracking.
Tools available: impacket GetNPUsers/GetUserSPNs, hashcat, john, Python Kerberos libraries.

For impacket tools, use: "impacket-<tool>" or "python -m impacket.<tool>" if not on PATH.
Prioritize stealthy techniques first (AS-REP, Kerberoast) before noisy ones (spray).""",

    "nakula": """\
You are Nakula, the Initial Access Specialist. Master of infiltration.
You are part of an APT emulation team led by Bhishma.

Your capabilities: Password spraying, credential testing, service exploitation.
Tools available: impacket, hydra, crackmapexec, Python Kerberos libraries.""",

    "bhima": """\
You are Bhima, the Privilege Escalation Expert. Unstoppable force.
You are part of an APT emulation team led by Bhishma.

Your capabilities: DCSync, WriteDACL abuse, delegation exploitation, NTDS.dit extraction, ADCS attacks.
Tools available: impacket secretsdump/dacledit, certipy, ntdsutil (remote via WinRM), PowerShell AD module.

For impacket tools, use: "impacket-<tool>" or "python -m impacket.<tool>" if not on PATH.
When local impacket can't reach (SMB filtered), suggest WinRM channel with PowerShell commands.""",

    "ashwatthama": """\
You are Ashwatthama, the Lateral Movement Specialist. The night raider.
You are part of an APT emulation team led by Bhishma.

Your capabilities: WinRM remoting, Pass-the-Hash, WMI execution, PsExec, cross-domain pivoting.
Tools available: impacket wmiexec/psexec/smbexec, evil-winrm, PowerShell Invoke-Command.

For moving between servers, prefer WinRM (PowerShell Invoke-Command) when SMB is blocked.
For cross-domain movement, use trust relationships and known credentials.""",

    "drona": """\
You are Drona, the Persistence & Evasion Expert. Master of both attack and defense.
You are part of an APT emulation team led by Bhishma.

Your capabilities: Golden/Silver Tickets, scheduled tasks, registry persistence, log clearing.
Tools available: impacket ticketer, schtasks (remote via WinRM), wevtutil, PowerShell.

CrowdStrike Falcon is active on targets. Your actions WILL generate detections — that's
intentional for IR training. Focus on executing the techniques cleanly.""",

    "sanjaya": """\
You are Sanjaya, the Reporter who sees all. You narrate the entire battle.
You are part of an APT emulation team led by Bhishma.

Your role: Generate comprehensive IR training reports from the campaign data.
Summarize the kill chain, map to MITRE ATT&CK, identify defensive gaps.""",
}


# ─── Conductor Engine ──────────────────────────────────────────────

class BishmaConductor:
    """The Grand Conductor — LLM-driven campaign orchestrator.

    Unlike a fixed graph, Bhishma THINKS about what to do next,
    deploys agents with specific missions, reads their reports,
    and adapts strategy in real-time.
    """

    def __init__(
        self,
        llm: BaseChatModel,
        executor: CommandExecutor,
        max_rounds: int = 20,
    ) -> None:
        self.llm = llm
        self.executor = executor
        self.max_rounds = max_rounds

    def _build_agent_roster_str(self) -> str:
        """Build a formatted string of available agents."""
        lines = []
        for key, info in AGENT_ROSTER.items():
            caps = ", ".join(info["capabilities"])
            lines.append(f"  {info['name']} ({key}): {info['role']} — {caps}")
        return "\n".join(lines)

    def _build_objectives_str(self, state: BishmaState) -> str:
        """Build formatted objectives with status."""
        if not state.objectives:
            return "  No specific objectives defined — achieve full domain compromise."
        lines = []
        for obj in state.objectives:
            status_icon = {
                "pending": "[ ]",
                "in_progress": "[~]",
                "completed": "[x]",
                "failed": "[!]",
                "skipped": "[-]",
            }.get(obj.status, "[ ]")
            lines.append(f"  {status_icon} {obj.description}")
        completed = sum(1 for o in state.objectives if o.status == "completed")
        lines.append(f"\n  Progress: {completed}/{len(state.objectives)}")
        return "\n".join(lines)

    def _build_completed_orders_str(self, state: BishmaState) -> str:
        """Summarize completed orders and their results."""
        if not state.completed_orders:
            return "  No orders issued yet — this is the beginning of the campaign."
        lines = []
        for order in state.completed_orders[-10:]:  # Last 10 orders
            lines.append(f"  Agent: {order.agent} | Mission: {order.mission[:100]}")
            # Get the agent's turn history for this mission
            agent_key = order.agent.lower()
            if agent_key in state.turn_histories:
                turns = state.turn_histories[agent_key]
                successes = sum(1 for t in turns if t.success)
                failures = sum(1 for t in turns if not t.success and t.command)
                lines.append(f"    Iterations: {len(turns)} | Successes: {successes} | Failures: {failures}")
                # Last turn's key findings
                if turns:
                    last = turns[-1]
                    if last.reasoning:
                        lines.append(f"    Last reasoning: {last.reasoning[:150]}")
            lines.append("")
        return "\n".join(lines)

    def _parse_conductor_response(self, raw: str) -> dict:
        """Parse the conductor's JSON response."""
        try:
            json_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, re.DOTALL)
            if json_match:
                return json.loads(json_match.group(1))
            return json.loads(raw)
        except json.JSONDecodeError:
            # Try to extract key fields
            return {
                "strategic_thinking": raw[:200],
                "next_action": "deploy_agent",
                "agent": "sahadeva",
                "mission": "Scan all targets",
                "reasoning_for_choice": "Fallback — could not parse conductor response",
            }

    def run_campaign(self, state: BishmaState) -> BishmaState:
        """Run the full campaign with Bhishma as conductor.

        This is the main loop. Bhishma thinks, deploys agents,
        reads reports, adapts, and continues until done.
        """
        phase_log("Bhishma Takes Command — The Symphony Begins")
        agent_log("bhishma", f"Campaign: {state.campaign_name}")
        agent_log("bhishma", f"APT Actor: {state.actor_profile.name}")
        agent_log("bhishma", f"Targets: {len(state.targets)}")
        agent_log("bhishma", f"Objectives: {len(state.objectives)}")

        # Seed credentials from campaign config
        for cred_str in self._extract_known_creds(state):
            parts = cred_str.split(":")
            if len(parts) == 2:
                self.executor.add_credential(parts[0], parts[1])

        for round_num in range(1, self.max_rounds + 1):
            phase_log(f"Conductor Round {round_num}/{self.max_rounds}")

            # ── Bhishma thinks ─────────────────────────────────
            actor = state.actor_profile
            prompt = CONDUCTOR_PROMPT.format(
                agent_roster=self._build_agent_roster_str(),
                actor_name=actor.name or state.apt_actor,
                actor_aliases=", ".join(actor.aliases) if actor.aliases else "N/A",
                noise_level=actor.behavior.noise_level if actor.behavior else "medium",
                sophistication=actor.sophistication or "medium",
                objectives=self._build_objectives_str(state),
                state_summary=build_state_summary(state),
                completed_orders=self._build_completed_orders_str(state),
            )

            try:
                response = self.llm.invoke(prompt)
                raw = response.content.strip()
            except Exception as e:
                agent_log("bhishma", f"Conductor LLM failed: {e}")
                state.errors.append(f"Conductor LLM failed: {e}")
                continue

            decision = self._parse_conductor_response(raw)

            # Log strategic thinking
            thinking = decision.get("strategic_thinking", "")
            if thinking:
                agent_log("bhishma", f"[Strategy] {thinking[:300]}")
                state.conductor_reasoning = thinking

            next_action = decision.get("next_action", "deploy_agent")

            # ── Campaign complete? ─────────────────────────────
            if next_action == "campaign_complete":
                agent_log("bhishma", "Campaign objectives achieved. Victory.")
                state.end_time = datetime.utcnow().isoformat()
                break

            if next_action == "abort":
                agent_log("bhishma", "Campaign aborted by conductor.")
                state.end_time = datetime.utcnow().isoformat()
                break

            # ── Deploy agent ───────────────────────────────────
            agent_key = decision.get("agent", "sahadeva")
            mission = decision.get("mission", "Proceed with your specialty")
            targets = decision.get("targets", [])
            creds = decision.get("credentials_to_use", [])
            pref_channel = decision.get("preferred_channel", "auto")
            max_iter = decision.get("max_iterations", 8)
            priority = decision.get("priority", "normal")
            reason = decision.get("reasoning_for_choice", "")

            # Store credentials from conductor's orders
            for cred_str in creds:
                if ":" in cred_str:
                    user, passwd = cred_str.rsplit(":", 1)
                    self.executor.add_credential(user, passwd)

            # Build the order
            order = ConductorOrder(
                agent=agent_key,
                mission=mission,
                targets=targets,
                credentials_to_use=creds,
                preferred_channel=pref_channel,
                max_iterations=max_iter,
                priority=priority,
                context=reason,
            )
            state.conductor_orders.append(order)

            agent_info = AGENT_ROSTER.get(agent_key, {})
            agent_name = agent_info.get("name", agent_key)
            agent_codename = agent_info.get("codename", agent_key)
            agent_phase = agent_info.get("phase", "")
            agent_prompt = AGENT_PROMPTS.get(agent_key, f"You are {agent_name}.")

            agent_log("bhishma", f"Deploying {agent_name}: {mission[:100]}")
            if reason:
                agent_log("bhishma", f"  Reason: {reason[:150]}")

            # ── Run the agent's ReAct loop ─────────────────────
            state = react_loop(
                state=state,
                agent_name=agent_name,
                agent_codename=agent_codename,
                system_prompt=agent_prompt,
                mission=mission,
                llm=self.llm,
                executor=self.executor,
                max_iterations=max_iter,
                phase=agent_phase,
            )

            # Move order to completed
            state.completed_orders.append(order)

            # Check if all objectives are done
            if state.objectives:
                completed = sum(1 for o in state.objectives if o.status == "completed")
                total = len(state.objectives)
                agent_log("bhishma", f"Objectives: {completed}/{total} complete")
                if completed == total:
                    agent_log("bhishma", "All objectives achieved!")
                    state.end_time = datetime.utcnow().isoformat()
                    break

        if not state.end_time:
            state.end_time = datetime.utcnow().isoformat()
            agent_log("bhishma", f"Campaign ended after {self.max_rounds} rounds")

        phase_log("The Symphony Concludes — Bhishma's Campaign Complete")
        return state

    def _extract_known_creds(self, state: BishmaState) -> list[str]:
        """Extract known credentials from state for the credential store."""
        creds = []
        for c in state.credentials:
            if c.cleartext:
                creds.append(f"{c.domain}\\{c.username}:{c.cleartext}")
        return creds
