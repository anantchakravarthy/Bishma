"""🎭 Bhishma — The Grand Commander (LangGraph Orchestrator).

The supreme commander of the Kaurava army orchestrates the
entire campaign through a LangGraph state graph with adaptive
routing, conditional edges, and inter-agent coordination.
"""

from __future__ import annotations

import random
import time
import uuid
from datetime import datetime
from typing import Any

from langchain_anthropic import ChatAnthropic
from langchain_groq import ChatGroq
from langgraph.graph import END, StateGraph

from bishma.actors.loader import load_actor_profile
from bishma.agents.ad_enum import build_ad_enum_prompt, run_ad_enum
from bishma.agents.arsenal_manager import (
    find_tools_by_category,
    run_arsenal_scan,
)
from bishma.agents.credential_harvest import (
    build_credential_prompt,
    run_credential_harvest,
)
from bishma.agents.initial_access import build_initial_access_prompt, run_initial_access
from bishma.agents.ir_reporter import run_ir_report
from bishma.agents.lateral_movement import (
    build_lateral_movement_prompt,
    run_lateral_movement,
)
from bishma.agents.persistence import build_persistence_prompt, run_persistence
from bishma.agents.privesc import build_privesc_prompt, run_privesc
from bishma.agents.recon import build_recon_prompt, run_recon
from bishma.agents.vyasa import run_vyasa
from bishma.config import BishmaConfig
from bishma.execution.executor import CommandExecutor
from bishma.execution.safety import check_high_risk, safety_check
from bishma.state.models import (
    BishmaState,
    CommandEntry,
    Target,
    ToolCategory,
)
from bishma.utils import agent_log, console, error, phase_log, print_banner, warning


class BishmaOrchestrator:
    """The Grand Commander — orchestrates the entire attack campaign.

    Uses LangGraph to create an adaptive state graph where agents
    coordinate through shared state with conditional routing.
    """

    def __init__(self, config: BishmaConfig) -> None:
        self.config = config
        self.executor = CommandExecutor(
            mode=config.execution.mode,
            timeout=config.execution.timeout_seconds,
        )

        # Initialize LLM clients
        if config.primary_llm == "claude" and config.claude.api_key:
            self.llm = ChatAnthropic(
                model=config.claude.model,
                api_key=config.claude.api_key,
                temperature=config.claude.temperature,
                max_tokens=config.claude.max_tokens,
            )
        elif config.groq.api_key:
            self.llm = ChatGroq(
                model=config.groq.model,
                api_key=config.groq.api_key,
                temperature=config.groq.temperature,
                max_tokens=config.groq.max_tokens,
            )
        else:
            raise RuntimeError(
                "No LLM configured. Set BISHMA_CLAUDE_API_KEY or BISHMA_GROQ_API_KEY."
            )

    def _get_llm_command(self, prompt: str) -> str:
        """Get a command from the LLM."""
        try:
            response = self.llm.invoke(prompt)
            return response.content.strip()
        except Exception as e:
            error(f"LLM call failed: {e}")
            return ""

    def _execute_agent_step(
        self,
        state: BishmaState,
        agent_name: str,
        prompt: str,
        phase: str,
        category: ToolCategory,
    ) -> BishmaState:
        """Execute a single agent step: LLM → safety check → approval → execute."""
        command = self._get_llm_command(prompt)
        if not command:
            state.errors.append(f"{agent_name}: LLM returned empty command")
            return state

        # Safety check
        is_safe, reason = safety_check(command)
        if not is_safe:
            state.errors.append(f"{agent_name}: {reason}")
            return state

        # High risk warning
        if check_high_risk(command):
            console.print(
                f"\n  [bold red]⚠️  HIGH RISK COMMAND from {agent_name}[/bold red]"
            )

        # Find the tool being used
        tool_name = command.split()[0] if command else ""

        # Execute through approval gate
        entry = self.executor.execute(
            agent=agent_name,
            command=command,
            phase=phase,
            tool_used=tool_name,
        )
        state.command_log.append(entry)

        # Apply jitter delay
        delay = random.randint(
            self.config.execution.min_delay,
            self.config.execution.max_delay,
        )
        if entry.executed:
            agent_log(
                agent_name.lower(),
                f"Waiting {delay}s before next action (operational jitter)...",
            )
            time.sleep(delay)

        return state

    # ─── LangGraph Node Functions ───────────────────────────────────

    def _node_vyasa(self, state: BishmaState) -> BishmaState:
        """Vyasa intelligence + payload staging node."""
        return run_vyasa(state)

    def _node_arsenal(self, state: BishmaState) -> BishmaState:
        """Arsenal scan node."""
        return run_arsenal_scan(state)

    def _node_recon(self, state: BishmaState) -> BishmaState:
        """Reconnaissance node — multiple iterations."""
        tools = [t.name for t in find_tools_by_category(state, ToolCategory.RECON)]
        prompt = build_recon_prompt(state, tools)

        # Run 2-3 recon commands
        for _ in range(2):
            state = self._execute_agent_step(
                state, "Sahadeva", prompt, "reconnaissance", ToolCategory.RECON
            )
            prompt = build_recon_prompt(state, tools)  # Refresh with new findings

        return run_recon(state)

    def _node_ad_enum(self, state: BishmaState) -> BishmaState:
        """AD Enumeration node."""
        tools = [t.name for t in find_tools_by_category(state, ToolCategory.AD_ENUM)]
        prompt = build_ad_enum_prompt(state, tools)

        for _ in range(2):
            state = self._execute_agent_step(
                state, "Yudhishthira", prompt, "ad_enumeration", ToolCategory.AD_ENUM
            )
            prompt = build_ad_enum_prompt(state, tools)

        return run_ad_enum(state)

    def _node_initial_access(self, state: BishmaState) -> BishmaState:
        """Initial access node."""
        tools = [t.name for t in find_tools_by_category(state, ToolCategory.INITIAL_ACCESS)]
        tools += [t.name for t in find_tools_by_category(state, ToolCategory.EXPLOITATION)]
        prompt = build_initial_access_prompt(state, tools)

        state = self._execute_agent_step(
            state, "Nakula", prompt, "initial_access", ToolCategory.INITIAL_ACCESS
        )
        return run_initial_access(state)

    def _node_credential_harvest(self, state: BishmaState) -> BishmaState:
        """Credential harvesting node."""
        tools = [t.name for t in find_tools_by_category(state, ToolCategory.CREDENTIAL_ACCESS)]
        prompt = build_credential_prompt(state, tools)

        for _ in range(2):
            state = self._execute_agent_step(
                state, "Arjuna", prompt, "credential_access", ToolCategory.CREDENTIAL_ACCESS
            )
            prompt = build_credential_prompt(state, tools)

        return run_credential_harvest(state)

    def _node_privesc(self, state: BishmaState) -> BishmaState:
        """Privilege escalation node."""
        tools = [t.name for t in find_tools_by_category(state, ToolCategory.PRIVILEGE_ESCALATION)]
        tools += [t.name for t in find_tools_by_category(state, ToolCategory.CREDENTIAL_ACCESS)]
        prompt = build_privesc_prompt(state, tools)

        state = self._execute_agent_step(
            state, "Bhima", prompt, "privilege_escalation", ToolCategory.PRIVILEGE_ESCALATION
        )
        return run_privesc(state)

    def _node_lateral_movement(self, state: BishmaState) -> BishmaState:
        """Lateral movement node."""
        tools = [t.name for t in find_tools_by_category(state, ToolCategory.LATERAL_MOVEMENT)]
        prompt = build_lateral_movement_prompt(state, tools)

        state = self._execute_agent_step(
            state, "Ashwatthama", prompt, "lateral_movement", ToolCategory.LATERAL_MOVEMENT
        )
        return run_lateral_movement(state)

    def _node_persistence(self, state: BishmaState) -> BishmaState:
        """Persistence and evasion node."""
        tools = [t.name for t in find_tools_by_category(state, ToolCategory.PERSISTENCE)]
        tools += [t.name for t in find_tools_by_category(state, ToolCategory.EVASION)]
        prompt = build_persistence_prompt(state, tools)

        state = self._execute_agent_step(
            state, "Drona", prompt, "persistence", ToolCategory.PERSISTENCE
        )
        return run_persistence(state)

    def _node_report(self, state: BishmaState) -> BishmaState:
        """IR report generation node."""
        return run_ir_report(state)

    # ─── Conditional Routing ────────────────────────────────────────

    def _route_after_recon(self, state: BishmaState) -> str:
        """Route after recon: proceed to AD enum if targets found, else retry."""
        if state.targets and any(t.services for t in state.targets):
            return "ad_enum"
        if len([e for e in state.command_log if e.agent == "Sahadeva"]) >= 4:
            return "ad_enum"  # Don't loop forever
        return "recon"

    def _route_after_creds(self, state: BishmaState) -> str:
        """Route after cred harvest: if creds found, escalate."""
        if state.credentials:
            return "privesc"
        if len([e for e in state.command_log if e.agent == "Arjuna"]) >= 4:
            return "privesc"
        return "initial_access"  # Try again from initial access

    def _route_after_lateral(self, state: BishmaState) -> str:
        """Route after lateral: if new targets, re-enumerate."""
        new_targets = len(state.targets) > len(state.completed_objectives)
        if new_targets and len(state.completed_phases) < 8:
            return "ad_enum"
        return "persistence"

    # ─── Graph Builder ──────────────────────────────────────────────

    def build_graph(self) -> StateGraph:
        """Build the LangGraph state graph for the campaign."""
        graph = StateGraph(BishmaState)

        # Add nodes
        graph.add_node("vyasa", self._node_vyasa)
        graph.add_node("arsenal", self._node_arsenal)
        graph.add_node("recon", self._node_recon)
        graph.add_node("ad_enum", self._node_ad_enum)
        graph.add_node("initial_access", self._node_initial_access)
        graph.add_node("credential_harvest", self._node_credential_harvest)
        graph.add_node("privesc", self._node_privesc)
        graph.add_node("lateral_movement", self._node_lateral_movement)
        graph.add_node("persistence", self._node_persistence)
        graph.add_node("report", self._node_report)

        # Set entry — Vyasa runs first (intel + payloads)
        graph.set_entry_point("vyasa")

        # Add edges
        graph.add_edge("vyasa", "arsenal")
        graph.add_edge("arsenal", "recon")
        graph.add_conditional_edges("recon", self._route_after_recon)
        graph.add_edge("ad_enum", "initial_access")
        graph.add_edge("initial_access", "credential_harvest")
        graph.add_conditional_edges("credential_harvest", self._route_after_creds)
        graph.add_edge("privesc", "lateral_movement")
        graph.add_conditional_edges("lateral_movement", self._route_after_lateral)
        graph.add_edge("persistence", "report")
        graph.add_edge("report", END)

        return graph

    def run_campaign(
        self,
        campaign_name: str,
        actor_name: str,
        targets: list[dict[str, str]],
        objectives: list[str] | None = None,
    ) -> BishmaState:
        """Run a full attack campaign.

        Args:
            campaign_name: Name of the campaign.
            actor_name: APT actor profile name.
            targets: List of target dicts with 'ip' and optional 'hostname'.
            objectives: Optional list of campaign objectives.

        Returns:
            Final BishmaState with all results.
        """
        print_banner()
        phase_log("Campaign Initialization — Bhishma Takes Command")

        # Build initial state
        actor_profile = load_actor_profile(actor_name)
        agent_log("bhishma", f"APT Actor: {actor_profile.name}")
        agent_log("bhishma", f"Mandiant ID: {actor_profile.mandiant_id or 'Custom'}")
        agent_log("bhishma", f"Noise Level: {actor_profile.behavior.noise_level}")
        agent_log("bhishma", f"Execution Mode: {self.config.execution.mode}")

        # Build targets with full metadata from campaign YAML
        parsed_targets = [
            Target(
                ip=t["ip"],
                hostname=t.get("hostname", ""),
                role=t.get("role", ""),
                notes=t.get("notes", ""),
            )
            for t in targets
        ]

        # Seed domain info from target metadata
        from bishma.state.models import DomainInfo

        domains = {t.get("domain", "") for t in targets if t.get("domain")}
        domain_controllers = [
            t["ip"] for t in targets if t.get("role") == "domain_controller"
        ]
        primary_domain = next(
            (t.get("domain", "") for t in targets if t.get("role") == "domain_controller"),
            "",
        )
        trusts = [d for d in domains if d != primary_domain and d]

        domain_info = DomainInfo(
            domain_name=primary_domain,
            domain_controllers=domain_controllers,
            trusts=trusts,
        )

        initial_state = BishmaState(
            campaign_id=str(uuid.uuid4())[:8],
            campaign_name=campaign_name,
            apt_actor=actor_name,
            actor_profile=actor_profile,
            start_time=datetime.utcnow().isoformat(),
            targets=parsed_targets,
            objectives=objectives or [],
            domain_info=domain_info,
        )

        # Build and compile graph
        graph = self.build_graph()
        compiled = graph.compile()

        agent_log("bhishma", "LangGraph campaign graph compiled — war begins")
        console.print()

        # Run the graph
        final_state = compiled.invoke(initial_state)

        return final_state
