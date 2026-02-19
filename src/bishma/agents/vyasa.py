"""📖 Vyasa — The Omniscient Chronicler (Intelligence, Payloads, Exploitation).

Ved Vyasa authored the Mahabharata and knew past, present, and future.
This agent combines three capabilities:

  1. 🌐 Intelligence — MITRE ATT&CK + Mandiant threat feeds
  2. 💣 Payloads — CALDERA-style atomic abilities + HTTP staging
  3. 🔌 Exploitation — Metasploit RPC + Sliver C2 control

Vyasa runs first in the graph, ensuring every agent has the latest
intelligence, pre-built abilities, and exploitation frameworks ready.
"""

from __future__ import annotations

import os
from typing import Any

from bishma.exploitation.msf_rpc import MetasploitRPC
from bishma.exploitation.sliver_client import SliverClient
from bishma.intelligence.mandiant_feed import (
    enrich_actor_profile,
    fetch_actor_report,
    fetch_latest_threats,
)
from bishma.intelligence.mitre_feed import (
    fetch_attack_techniques,
    fetch_threat_groups,
    get_newly_added_techniques,
    get_techniques_for_group,
)
from bishma.payloads.abilities import AbilityRegistry
from bishma.payloads.stager import PayloadStager
from bishma.state.models import BishmaState
from bishma.utils import agent_log, console, info, phase_log, success, warning


class VyasaAgent:
    """The Omniscient Chronicler — Intelligence, Payloads, Exploitation.

    Three-phase execution:
      1. Pre-campaign: Fetch latest intel, enrich actor profile
      2. Pre-attack: Load abilities, start stager, connect to C2 frameworks
      3. On-demand: Other agents query Vyasa for abilities and exploits
    """

    def __init__(self) -> None:
        self.ability_registry = AbilityRegistry()
        self.stager: PayloadStager | None = None
        self.msf: MetasploitRPC | None = None
        self.sliver: SliverClient | None = None

        # Intelligence cache
        self.attack_techniques: list[dict[str, Any]] = []
        self.threat_groups: list[dict[str, Any]] = []
        self.new_techniques: list[dict[str, Any]] = []
        self.actor_enrichment: dict[str, Any] = {}

    # ─── Phase 1: Intelligence ──────────────────────────────────────

    def gather_intelligence(self, state: BishmaState) -> BishmaState:
        """Fetch latest MITRE ATT&CK + Mandiant intel.

        Updates state with new techniques and enriched actor data.
        """
        phase_log("Vyasa — Intelligence Gathering")

        # 1. MITRE ATT&CK techniques (free, no key needed)
        agent_log("vyasa", "Querying MITRE ATT&CK STIX/TAXII feed...")
        self.attack_techniques = fetch_attack_techniques()
        agent_log("vyasa", f"Loaded {len(self.attack_techniques)} ATT&CK techniques")

        # 2. Threat groups
        self.threat_groups = fetch_threat_groups()
        agent_log("vyasa", f"Loaded {len(self.threat_groups)} threat groups")

        # 3. New/modified techniques (last 90 days)
        self.new_techniques = get_newly_added_techniques(days=90)
        if self.new_techniques:
            agent_log(
                "vyasa",
                f"⚠️  {len(self.new_techniques)} techniques added/modified in last 90 days",
            )
            for t in self.new_techniques[:5]:
                info(f"    NEW: {t['technique_id']} — {t['name']}")

        # 4. Get techniques for the campaign's APT actor
        if state.apt_actor:
            actor_techniques = get_techniques_for_group(state.apt_actor)
            if actor_techniques:
                agent_log(
                    "vyasa",
                    f"MITRE maps {len(actor_techniques)} techniques to {state.apt_actor}",
                )

                # Compare with actor profile
                if state.actor_profile:
                    known = set(state.actor_profile.preferred_techniques)
                    from_mitre = set(actor_techniques)
                    new_from_mitre = from_mitre - known
                    if new_from_mitre:
                        agent_log(
                            "vyasa",
                            f"🆕 {len(new_from_mitre)} techniques in MITRE not in profile: "
                            f"{', '.join(list(new_from_mitre)[:5])}",
                        )

        # 5. Mandiant intelligence (works with or without API key)
        mandiant_key = os.environ.get("BISHMA_MANDIANT_API_KEY", "")
        if state.apt_actor:
            self.actor_enrichment = enrich_actor_profile(
                actor_name=state.apt_actor,
                current_techniques=(
                    state.actor_profile.preferred_techniques
                    if state.actor_profile else []
                ),
                api_key=mandiant_key,
            )

            source = self.actor_enrichment.get("source", "unknown")
            agent_log("vyasa", f"Mandiant intelligence source: {source}")

            suggestions = self.actor_enrichment.get("suggestions", [])
            if suggestions:
                agent_log(
                    "vyasa",
                    f"📝 {len(suggestions)} new technique suggestions from Mandiant intel",
                )

        # 6. Latest threat reports
        latest = fetch_latest_threats(api_key=mandiant_key, limit=5)
        if latest:
            agent_log("vyasa", f"Latest {len(latest)} threat reports retrieved")

        success("Intelligence phase complete")
        return state

    # ─── Phase 2: Payload & Framework Setup ─────────────────────────

    def prepare_arsenal(self, state: BishmaState) -> BishmaState:
        """Load CALDERA abilities, start stager, connect to exploitation frameworks."""
        phase_log("Vyasa — Arsenal Preparation")

        # 1. Load atomic ability packs
        self.ability_registry.load_default()
        abilities = self.ability_registry.list_all()
        agent_log("vyasa", f"Loaded {len(abilities)} atomic abilities")

        # Show abilities by tactic
        tactics = {}
        for a in abilities:
            tactic = a["tactic"]
            tactics[tactic] = tactics.get(tactic, 0) + 1
        for tactic, count in sorted(tactics.items()):
            info(f"    {tactic}: {count} abilities")

        # 2. Start payload stager
        stager_port = int(os.environ.get("BISHMA_STAGER_PORT", "8443"))
        self.stager = PayloadStager(port=stager_port)
        self.stager.start()

        # 3. Connect to Metasploit RPC (if available)
        msf_password = os.environ.get("BISHMA_MSF_PASSWORD", "")
        if msf_password:
            msf_host = os.environ.get("BISHMA_MSF_HOST", "127.0.0.1")
            msf_port = int(os.environ.get("BISHMA_MSF_PORT", "55553"))
            self.msf = MetasploitRPC(
                host=msf_host, port=msf_port, password=msf_password,
            )
            self.msf.connect()
        else:
            agent_log("vyasa", "Metasploit RPC not configured (optional)")

        # 4. Connect to Sliver C2 (if available)
        sliver_config = os.environ.get("BISHMA_SLIVER_CONFIG", "")
        if sliver_config:
            self.sliver = SliverClient(config_path=sliver_config)
            self.sliver.connect_sync()
        else:
            agent_log("vyasa", "Sliver C2 not configured (optional)")

        success("Arsenal preparation complete")
        return state

    # ─── Phase 3: On-Demand Queries ─────────────────────────────────

    def get_ability_for_technique(
        self, technique_id: str, stealth: bool = True,
    ) -> dict[str, Any] | None:
        """Get the best ability for a MITRE technique.

        Args:
            technique_id: MITRE technique ID (e.g., T1558.003).
            stealth: If True, prefer stealthiest ability.

        Returns:
            Ability dict or None.
        """
        if stealth:
            ability = self.ability_registry.find_stealthy(technique_id)
        else:
            abilities = self.ability_registry.find_by_technique(technique_id)
            ability = abilities[0] if abilities else None

        if ability:
            return {
                "name": ability.name,
                "command": ability.command,
                "executor": ability.executor,
                "risk": ability.detection_risk,
                "cleanup": ability.cleanup,
                "input_params": ability.input_params,
            }
        return None

    def search_msf_modules(self, query: str) -> list[dict[str, str]]:
        """Search Metasploit modules for a given query."""
        if not self.msf or not self.msf.connected:
            return []
        return self.msf.search_modules(query)

    def get_msf_sessions(self) -> dict[str, Any]:
        """Get active Metasploit sessions."""
        if not self.msf or not self.msf.connected:
            return {}
        return self.msf.list_sessions()

    def stage_payload(self, content: str, filename: str) -> str:
        """Stage a payload and return download URL."""
        if not self.stager:
            return ""
        return self.stager.stage_content(content, filename)

    def generate_cradle(self, filename: str, method: str = "powershell") -> str:
        """Generate a download cradle for a staged payload."""
        if not self.stager:
            return ""
        return self.stager.generate_cradle(filename, method)

    def cleanup(self) -> None:
        """Cleanup — stop stager, disconnect frameworks."""
        if self.stager:
            self.stager.stop()
        if self.msf:
            self.msf.disconnect()
        if self.sliver:
            self.sliver.disconnect()


# ─── LangGraph Node Function ────────────────────────────────────────

# Global instance for inter-agent queries
_vyasa: VyasaAgent | None = None


def get_vyasa() -> VyasaAgent:
    """Get the global Vyasa agent instance."""
    global _vyasa
    if _vyasa is None:
        _vyasa = VyasaAgent()
    return _vyasa


def run_vyasa(state: BishmaState) -> BishmaState:
    """LangGraph node function — runs both intelligence and arsenal phases.

    This is the first node in the campaign graph.
    """
    vyasa = get_vyasa()

    # Phase 1: Intelligence
    state = vyasa.gather_intelligence(state)

    # Phase 2: Arsenal preparation
    state = vyasa.prepare_arsenal(state)

    return state
