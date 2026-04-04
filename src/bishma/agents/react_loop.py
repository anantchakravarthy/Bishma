"""ReAct Loop Engine — Reasoning + Acting for Bishma agents.

Instead of firing one command and moving on, each agent now:
  1. Sees the current state + its previous actions and outputs
  2. Reasons about what to do next
  3. Returns structured JSON: reasoning, command, channel, completion signal
  4. Executes the command via the appropriate channel
  5. Sees the full output
  6. Loops until objective is met or max iterations reached

This is what makes Bishma think like a human operator.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable

from bishma.execution.safety import check_high_risk, safety_check
from bishma.state.models import (
    BishmaState,
    CommandEntry,
    TurnEntry,
)
from bishma.utils import agent_log, console, error, warning

if TYPE_CHECKING:
    from langchain_core.language_models import BaseChatModel

    from bishma.execution.executor import CommandExecutor


# ─── Structured Response Schema ────────────────────────────────────

REACT_RESPONSE_SCHEMA = """\
You MUST respond with valid JSON matching this exact schema:
{
  "reasoning": "Your analysis of the current situation and why you're choosing this action",
  "action": "execute | complete | escalate",
  "command": "The exact command to run (empty string if action is complete/escalate)",
  "channel": "local | winrm | ldap | smb | kerberos | auto",
  "target_host": "IP or hostname of the target (empty if local)",
  "credential": "domain\\\\username to use (empty if not needed)",
  "mitre_technique": "T-code (e.g., T1046)",
  "objective_update": "Which objective this advances (empty if none)",
  "findings": "What you learned from the last command output (empty on first iteration)"
}

Actions:
- "execute": Run the command via the specified channel
- "complete": This agent's mission is accomplished. Include findings summary in reasoning.
- "escalate": This agent is stuck and needs the conductor to reassign or help.

Channels:
- "local": Run on the attack machine (nmap, impacket, python scripts)
- "winrm": Run PowerShell remotely via WinRM on target_host
- "ldap": Execute an LDAP query/modification against target_host
- "smb": Execute via SMB (psexec, smbclient, file operations)
- "auto": Let the system pick the best available channel for target_host
"""


# ─── Turn History Formatter ────────────────────────────────────────

def format_turn_history(turns: list[TurnEntry]) -> str:
    """Format turn history for inclusion in agent prompt."""
    if not turns:
        return "  No previous actions in this mission."

    lines = []
    for t in turns:
        lines.append(f"  --- Iteration {t.iteration} ---")
        lines.append(f"  Reasoning: {t.reasoning}")
        lines.append(f"  Command: {t.command}")
        lines.append(f"  Channel: {t.channel} | Target: {t.target_host or 'local'}")
        if t.success:
            # Truncate long output but keep first and last parts
            output = t.output
            if len(output) > 3000:
                output = output[:1500] + "\n  [...truncated...]\n" + output[-1500:]
            lines.append(f"  Result (SUCCESS):\n{_indent(output, 4)}")
        else:
            lines.append(f"  Result (FAILED): {t.error or t.output[:500]}")
        lines.append("")
    return "\n".join(lines)


def _indent(text: str, spaces: int) -> str:
    """Indent every line of text."""
    prefix = " " * spaces
    return "\n".join(prefix + line for line in text.split("\n"))


# ─── State Summary Builder ─────────────────────────────────────────

def build_state_summary(state: BishmaState) -> str:
    """Build a concise summary of current campaign state for agent context."""
    lines = []

    # Targets
    lines.append("TARGETS:")
    for t in state.targets:
        services = ", ".join(f"{s.port}/{s.service_name}" for s in t.services)
        channels = ""
        if t.access.channels:
            ch_list = [f"{c.channel}:{'OK' if c.reachable else 'NO'}" for c in t.access.channels]
            channels = f" | Channels: {', '.join(ch_list)}"
        lines.append(
            f"  {t.ip} ({t.hostname or '?'}) role={t.role or '?'} "
            f"services=[{services or 'unknown'}]{channels}"
        )
        if t.notes:
            lines.append(f"    Notes: {t.notes}")

    # Domain info
    if state.domain_info.domain_name:
        lines.append(f"\nDOMAIN: {state.domain_info.domain_name}")
        if state.domain_info.domain_controllers:
            lines.append(f"  DCs: {', '.join(state.domain_info.domain_controllers)}")
        if state.domain_info.trusts:
            lines.append(f"  Trusts: {', '.join(state.domain_info.trusts)}")
        if state.domain_info.domain_sid:
            lines.append(f"  SID: {state.domain_info.domain_sid}")

    # Discovered users
    if state.discovered_users:
        lines.append(f"\nDISCOVERED USERS ({len(state.discovered_users)}):")
        for u in state.discovered_users[:20]:
            flags = []
            if u.kerberoastable:
                flags.append("KERBEROASTABLE")
            if u.asrep_roastable:
                flags.append("ASREP")
            if u.delegation:
                flags.append(f"DELEG:{u.delegation}")
            if u.admin_count:
                flags.append("ADMIN")
            flag_str = f" [{', '.join(flags)}]" if flags else ""
            lines.append(f"  {u.username}{flag_str}")

    # Credentials
    if state.credentials:
        lines.append(f"\nCREDENTIALS ({len(state.credentials)}):")
        for c in state.credentials:
            lines.append(
                f"  {c.domain}\\{c.username} type={c.credential_type} "
                f"priv={c.privilege_level} source={c.source}"
            )

    # Compromised accounts
    if state.compromised_accounts:
        lines.append(f"\nCOMPROMISED ACCOUNTS ({len(state.compromised_accounts)}):")
        for ca in state.compromised_accounts:
            lines.append(f"  {ca.domain}\\{ca.username} priv={ca.privilege_level} via={ca.method}")

    # Objectives status
    pending = [o for o in state.objectives if o.status == "pending"]
    completed = [o for o in state.objectives if o.status == "completed"]
    if state.objectives:
        lines.append(f"\nOBJECTIVES: {len(completed)}/{len(state.objectives)} completed")
        for o in pending[:5]:
            lines.append(f"  [ ] {o.description}")

    return "\n".join(lines)


# ─── Response Parser ───────────────────────────────────────────────

def parse_react_response(raw: str) -> dict[str, Any]:
    """Parse the LLM's structured JSON response, with fallback."""
    # Try direct JSON parse
    try:
        # Extract JSON from possible markdown code blocks
        json_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, re.DOTALL)
        if json_match:
            return json.loads(json_match.group(1))
        # Try the whole thing as JSON
        return json.loads(raw)
    except json.JSONDecodeError:
        pass

    # Fallback: extract fields with regex
    result = {
        "reasoning": "",
        "action": "execute",
        "command": "",
        "channel": "local",
        "target_host": "",
        "credential": "",
        "mitre_technique": "",
        "objective_update": "",
        "findings": "",
    }

    # Try to find a command in the response
    # Look for common command patterns
    for line in raw.split("\n"):
        line = line.strip()
        if line and not line.startswith("#") and not line.startswith("//"):
            # Check if it looks like a command
            cmd_indicators = [
                "nmap", "impacket", "python", "GetUserSPNs", "GetNPUsers",
                "secretsdump", "bloodhound", "ldapsearch", "schtasks",
                "Invoke-Command", "Get-AD", "reg save", "wevtutil",
                "certipy", "crackmapexec", "netexec", "evil-winrm",
                "wmiexec", "psexec", "smbexec", "ntdsutil",
            ]
            if any(indicator in line for indicator in cmd_indicators):
                result["command"] = line
                result["reasoning"] = "Extracted command from unstructured response"
                break

    return result


# ─── Core ReAct Loop ───────────────────────────────────────────────

def react_loop(
    state: BishmaState,
    agent_name: str,
    agent_codename: str,
    system_prompt: str,
    mission: str,
    llm: BaseChatModel,
    executor: CommandExecutor,
    max_iterations: int = 8,
    phase: str = "",
) -> BishmaState:
    """Run a ReAct reasoning loop for a single agent mission.

    The agent sees its previous outputs, reasons about what to do,
    executes, observes the result, and loops until done.

    Args:
        state: Current campaign state.
        agent_name: Display name (e.g., "Sahadeva").
        agent_codename: Registry key (e.g., "sahadeva").
        system_prompt: The agent's personality and capabilities prompt.
        mission: Specific orders from the conductor for this mission.
        llm: LLM instance for reasoning.
        executor: Command executor (multi-channel).
        max_iterations: Maximum loop iterations.
        phase: Current attack phase name.

    Returns:
        Updated BishmaState.
    """
    turns: list[TurnEntry] = []
    agent_log(agent_codename, f"Mission received: {mission}")

    for iteration in range(1, max_iterations + 1):
        # ── Build the full prompt ──────────────────────────────
        state_summary = build_state_summary(state)
        history_str = format_turn_history(turns)

        full_prompt = f"""{system_prompt}

═══ CONDUCTOR'S ORDERS ═══
{mission}

═══ CAMPAIGN STATE ═══
{state_summary}

═══ YOUR PREVIOUS ACTIONS THIS MISSION ═══
{history_str}

═══ RESPONSE FORMAT ═══
{REACT_RESPONSE_SCHEMA}

Iteration {iteration}/{max_iterations}. Think carefully about what you've learned so far.
If your mission is accomplished, use action "complete".
If you're stuck after trying multiple approaches, use action "escalate".
Respond with JSON only."""

        # ── Call LLM ───────────────────────────────────────────
        try:
            response = llm.invoke(full_prompt)
            raw_response = response.content.strip()
        except Exception as e:
            error(f"{agent_name} LLM call failed: {e}")
            state.errors.append(f"{agent_name}: LLM call failed: {e}")
            break

        # ── Parse structured response ─────────────────────────
        parsed = parse_react_response(raw_response)
        reasoning = parsed.get("reasoning", "")
        action = parsed.get("action", "execute")
        command = parsed.get("command", "")
        channel = parsed.get("channel", "local")
        target_host = parsed.get("target_host", "")
        credential = parsed.get("credential", "")
        mitre_technique = parsed.get("mitre_technique", "")
        objective_update = parsed.get("objective_update", "")
        findings = parsed.get("findings", "")

        # Log reasoning
        if reasoning:
            agent_log(agent_codename, f"[Think] {reasoning[:200]}")

        # ── Handle completion ─────────────────────────────────
        if action == "complete":
            agent_log(agent_codename, f"Mission complete after {iteration} iterations")
            if findings:
                agent_log(agent_codename, f"[Findings] {findings[:200]}")
            # Update objective if specified
            if objective_update:
                for obj in state.objectives:
                    if objective_update.lower() in obj.description.lower() and obj.status != "completed":
                        obj.status = "completed"
                        obj.completion_evidence = findings or reasoning
                        obj.completed_at = datetime.utcnow().isoformat()
                        break
            break

        # ── Handle escalation ─────────────────────────────────
        if action == "escalate":
            agent_log(agent_codename, f"Escalating to conductor: {reasoning}")
            state.agent_notes[f"{agent_codename}_escalation"] = reasoning
            break

        # ── Handle execution ──────────────────────────────────
        if not command:
            agent_log(agent_codename, "No command generated, skipping iteration")
            turns.append(TurnEntry(
                iteration=iteration,
                reasoning=reasoning,
                command="",
                error="No command generated",
            ))
            continue

        # Safety check
        is_safe, reason = safety_check(command)
        if not is_safe:
            agent_log(agent_codename, f"BLOCKED: {reason}")
            turns.append(TurnEntry(
                iteration=iteration,
                reasoning=reasoning,
                command=command,
                success=False,
                error=f"Safety blocked: {reason}",
            ))
            continue

        # High risk warning
        if check_high_risk(command):
            console.print(
                f"\n  [bold red]⚠  HIGH RISK from {agent_name}[/bold red]: {command[:80]}"
            )

        # ── Execute via appropriate channel ────────────────────
        agent_log(agent_codename, f"[Execute] ({channel}) {command[:100]}")

        entry = executor.execute(
            agent=agent_name,
            command=command,
            phase=phase,
            tool_used=command.split()[0] if command else "",
            channel=channel,
            target_host=target_host,
            credential=credential,
        )
        state.command_log.append(entry)

        # Build turn entry with full output
        turn = TurnEntry(
            iteration=iteration,
            reasoning=reasoning,
            command=command,
            channel=channel,
            target_host=target_host,
            output=entry.result or "",
            success=entry.success,
            error="" if entry.success else (entry.result or "Command failed"),
            mitre_technique=mitre_technique,
        )
        turns.append(turn)

        # Update target access info based on execution result
        if target_host:
            for target in state.targets:
                if target.ip == target_host or target.hostname == target_host:
                    target.access.update_channel(
                        channel=channel,
                        reachable=entry.success,
                        credential=credential,
                        error="" if entry.success else (entry.result or "")[:200],
                    )
                    break

        # Log result summary
        if entry.success:
            result_preview = (entry.result or "")[:150]
            agent_log(agent_codename, f"[Result] {result_preview}")
        else:
            agent_log(agent_codename, f"[Failed] {(entry.result or 'No output')[:150]}")

        # Update MITRE technique on command entry
        if mitre_technique:
            entry.mitre_technique = mitre_technique

    # Store turn history in state
    state.turn_histories[agent_codename] = turns

    return state
