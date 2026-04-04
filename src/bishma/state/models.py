"""Bishma State Models — Shared state for the entire attack campaign.

All data flows through BishmaState via LangGraph. Every agent reads
from and writes to this shared state, enabling inter-agent coordination.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# ─── Enums ──────────────────────────────────────────────────────────


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class ExecutionMode(str, Enum):
    APPROVAL = "approval"
    PLAN_ONLY = "plan-only"
    AUTONOMOUS = "autonomous"


class DetectionStatus(str, Enum):
    DETECTED = "detected"
    MISSED = "missed"
    UNKNOWN = "unknown"
    SIMULATED = "simulated"


class ToolCategory(str, Enum):
    RECON = "recon"
    AD_ENUM = "ad_enum"
    CREDENTIAL_ACCESS = "credential_access"
    INITIAL_ACCESS = "initial_access"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    PERSISTENCE = "persistence"
    EVASION = "evasion"
    EXPLOITATION = "exploitation"
    C2 = "command_and_control"
    EXFILTRATION = "exfiltration"
    PASSWORD_CRACKING = "password_cracking"


class InstallMethod(str, Enum):
    APT = "apt"
    PIP = "pip"
    PIPX = "pipx"
    GO = "go"
    GIT = "git"
    CARGO = "cargo"
    MANUAL = "manual"
    BUILTIN = "builtin"


class ObjectiveStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


# ─── Arsenal Models (Parashurama) ──────────────────────────────────


class KaliTool(BaseModel):
    """A single offensive tool on the Kali box."""

    name: str = Field(description="Tool name (e.g., 'impacket-GetUserSPNs')")
    binary_path: str = Field(default="", description="Absolute path to binary")
    version: str = Field(default="unknown")
    package_name: str = Field(default="", description="Package name for install")
    install_method: InstallMethod = Field(default=InstallMethod.APT)
    install_command: str = Field(default="", description="Exact install command")
    category: ToolCategory = Field(default=ToolCategory.RECON)
    mitre_techniques: list[str] = Field(default_factory=list, description="MITRE ATT&CK IDs")
    detection_risk: Severity = Field(default=Severity.MEDIUM)
    alternatives: list[str] = Field(default_factory=list)
    installed: bool = Field(default=False)
    description: str = Field(default="")


class ToolRegistry(BaseModel):
    """Complete inventory of available offensive tools."""

    scan_timestamp: str = Field(default="")
    kali_version: str = Field(default="unknown")
    tools: list[KaliTool] = Field(default_factory=list)
    missing_critical: list[str] = Field(default_factory=list)
    tools_installed_during_campaign: list[str] = Field(default_factory=list)


# ─── Target Models ─────────────────────────────────────────────────


class Service(BaseModel):
    """A discovered network service."""

    port: int
    protocol: str = Field(default="tcp")
    service_name: str = Field(default="")
    version: str = Field(default="")
    banner: str = Field(default="")


class ChannelStatus(BaseModel):
    """Reachability status of a specific execution channel for a target."""

    channel: str = Field(description="winrm, smb, ldap, kerberos, rdp, local")
    reachable: bool = Field(default=False)
    last_tested: str = Field(default="")
    working_credentials: list[str] = Field(
        default_factory=list, description="usernames that authenticated successfully"
    )
    error_message: str = Field(default="")
    port: int = Field(default=0)


class TargetAccess(BaseModel):
    """Per-target tracking of which execution channels work."""

    channels: list[ChannelStatus] = Field(default_factory=list)
    preferred_channel: str = Field(default="", description="Best working channel")
    channel_preference_order: list[str] = Field(
        default_factory=lambda: ["winrm", "smb", "local"]
    )

    def update_channel(self, channel: str, reachable: bool, credential: str = "", error: str = "") -> None:
        """Update or add a channel status entry."""
        for cs in self.channels:
            if cs.channel == channel:
                cs.reachable = reachable
                cs.last_tested = datetime.utcnow().isoformat()
                cs.error_message = error
                if credential and credential not in cs.working_credentials:
                    cs.working_credentials.append(credential)
                return
        self.channels.append(
            ChannelStatus(
                channel=channel,
                reachable=reachable,
                last_tested=datetime.utcnow().isoformat(),
                working_credentials=[credential] if credential else [],
                error_message=error,
            )
        )
        # Update preferred channel
        if reachable:
            for pref in self.channel_preference_order:
                for cs in self.channels:
                    if cs.channel == pref and cs.reachable:
                        self.preferred_channel = pref
                        return

    def get_best_channel(self) -> str | None:
        """Return the best reachable channel based on preference order."""
        reachable = {cs.channel for cs in self.channels if cs.reachable}
        for pref in self.channel_preference_order:
            if pref in reachable:
                return pref
        return None


class Target(BaseModel):
    """A target host in the environment."""

    ip: str
    hostname: str = Field(default="")
    os: str = Field(default="")
    services: list[Service] = Field(default_factory=list)
    domain_joined: bool = Field(default=False)
    role: str = Field(default="", description="e.g., 'domain_controller', 'workstation'")
    notes: str = Field(default="")
    access: TargetAccess = Field(default_factory=TargetAccess)


class DomainInfo(BaseModel):
    """Active Directory domain information."""

    domain_name: str = Field(default="")
    netbios_name: str = Field(default="")
    forest: str = Field(default="")
    domain_controllers: list[str] = Field(default_factory=list)
    functional_level: str = Field(default="")
    trusts: list[str] = Field(default_factory=list)
    domain_sid: str = Field(default="")


class ADUser(BaseModel):
    """A discovered Active Directory user."""

    username: str
    display_name: str = Field(default="")
    sid: str = Field(default="")
    groups: list[str] = Field(default_factory=list)
    spn: list[str] = Field(default_factory=list, description="Service Principal Names")
    asrep_roastable: bool = Field(default=False)
    kerberoastable: bool = Field(default=False)
    delegation: str = Field(default="", description="Delegation type if configured")
    admin_count: bool = Field(default=False)
    description: str = Field(default="")
    compromised: bool = Field(default=False)
    compromise_method: str = Field(default="")


# ─── Credential Models ─────────────────────────────────────────────


class Credential(BaseModel):
    """A captured credential."""

    username: str
    domain: str = Field(default="")
    credential_type: str = Field(
        default="password",
        description="password, ntlm_hash, aes256_key, kerberos_ticket, certificate",
    )
    value: str = Field(default="[REDACTED]", description="Hash/ticket (redacted in reports)")
    source: str = Field(default="", description="How obtained: AS-REP, Kerberoast, DCSync, etc.")
    cracked: bool = Field(default=False)
    cleartext: str = Field(default="")
    privilege_level: str = Field(default="user", description="user, admin, domain_admin")
    obtained_at: str = Field(default="")
    obtained_by: str = Field(default="", description="Agent that captured this")


class CompromisedAccount(BaseModel):
    """An account that was fully compromised during the campaign."""

    username: str
    domain: str = Field(default="")
    privilege_level: str = Field(default="user")
    method: str = Field(default="", description="AS-REP, Kerberoast, DCSync, GenericAll, etc.")
    time_to_compromise: float = Field(default=0.0, description="Seconds from campaign start")
    agent_responsible: str = Field(default="")
    credentials: list[Credential] = Field(default_factory=list)


# ─── Command & Telemetry Models ────────────────────────────────────


class CommandEntry(BaseModel):
    """A single command executed during the campaign."""

    id: str = Field(default="")
    timestamp: str = Field(default="")
    agent: str = Field(default="", description="Agent that issued this command")
    phase: str = Field(default="")
    command: str = Field(default="")
    tool_used: str = Field(default="")
    target_host: str = Field(default="")
    channel: str = Field(default="local", description="Execution channel: local, winrm, ldap, smb")
    result: str = Field(default="")
    success: bool = Field(default=False)
    approved: bool = Field(default=False, description="User approved execution")
    executed: bool = Field(default=False, description="Actually ran vs plan-only")
    mitre_tactic: str = Field(default="")
    mitre_technique: str = Field(default="")
    detection_status: DetectionStatus = Field(default=DetectionStatus.UNKNOWN)
    notes: str = Field(default="")


class TelemetryEvent(BaseModel):
    """CrowdStrike-format telemetry event."""

    timestamp: str = Field(default="")
    agent_name: str = Field(default="")
    mitre_tactic: str = Field(default="", description="e.g., TA0006")
    mitre_tactic_name: str = Field(default="", description="e.g., Credential Access")
    mitre_technique: str = Field(default="", description="e.g., T1558.003")
    mitre_technique_name: str = Field(default="", description="e.g., Kerberoasting")
    command_executed: str = Field(default="")
    process_name: str = Field(default="")
    parent_process: str = Field(default="")
    user_context: str = Field(default="")
    target_host: str = Field(default="")
    detection_likelihood: Severity = Field(default=Severity.MEDIUM)
    crowdstrike_alert_type: str = Field(default="")
    expected_falcon_severity: Severity = Field(default=Severity.MEDIUM)
    detection_status: DetectionStatus = Field(default=DetectionStatus.UNKNOWN)
    evasion_notes: str = Field(default="")


class EDRDetection(BaseModel):
    """A CrowdStrike Falcon detection event (real or simulated)."""

    detection_id: str = Field(default="")
    timestamp: str = Field(default="")
    alert_type: str = Field(default="")
    severity: Severity = Field(default=Severity.MEDIUM)
    technique: str = Field(default="")
    process: str = Field(default="")
    command_line: str = Field(default="")
    user: str = Field(default="")
    host: str = Field(default="")
    simulated: bool = Field(default=True)
    description: str = Field(default="")


# ─── Attack Chain & IR Models ──────────────────────────────────────


class AttackChainStep(BaseModel):
    """A single step in the MITRE ATT&CK kill chain."""

    step_number: int = Field(default=0)
    timestamp: str = Field(default="")
    phase: str = Field(default="")
    agent: str = Field(default="")
    tactic: str = Field(default="")
    technique_id: str = Field(default="")
    technique_name: str = Field(default="")
    description: str = Field(default="")
    command: str = Field(default="")
    result: str = Field(default="")
    success: bool = Field(default=False)
    detection_status: DetectionStatus = Field(default=DetectionStatus.UNKNOWN)
    evidence: list[str] = Field(default_factory=list)


class IOC(BaseModel):
    """An Indicator of Compromise generated during the campaign."""

    ioc_type: str = Field(default="", description="hash, ip, domain, filename, registry, etc.")
    value: str = Field(default="")
    context: str = Field(default="")
    agent: str = Field(default="")


class Flag(BaseModel):
    """A captured flag/artifact during the campaign."""

    flag_type: str = Field(default="", description="ntlm_hash, krb_ticket, golden_ticket, etc.")
    value: str = Field(default="[REDACTED]")
    description: str = Field(default="")
    captured_by: str = Field(default="")
    captured_at: str = Field(default="")
    significance: Severity = Field(default=Severity.HIGH)


class DefensiveGap(BaseModel):
    """A defensive gap identified during the campaign."""

    gap_id: str = Field(default="")
    title: str = Field(default="")
    description: str = Field(default="")
    mitre_technique: str = Field(default="")
    was_detected: bool = Field(default=False)
    severity: Severity = Field(default=Severity.HIGH)
    recommendation: str = Field(default="")
    detection_rule_suggestion: str = Field(default="")
    event_ids_to_monitor: list[str] = Field(default_factory=list)


class IRTrainingScore(BaseModel):
    """Overall scoring of the IR team's detection capability."""

    total_actions: int = Field(default=0)
    detected_actions: int = Field(default=0)
    missed_actions: int = Field(default=0)
    detection_rate: float = Field(default=0.0)
    evasion_score: float = Field(default=0.0, description="0-100, higher = more evasive")
    avg_time_to_detect_seconds: float = Field(default=0.0)
    total_dwell_time_seconds: float = Field(default=0.0)
    critical_misses: list[str] = Field(default_factory=list)
    accounts_compromised: int = Field(default=0)
    persistence_planted: int = Field(default=0)
    overall_grade: str = Field(default="", description="A-F")
    priority_fixes: list[str] = Field(default_factory=list)


# ─── Objective Tracking ────────────────────────────────────────────


class Objective(BaseModel):
    """A campaign objective with tracking."""

    id: str = Field(default="")
    description: str = Field(default="")
    status: ObjectiveStatus = Field(default=ObjectiveStatus.PENDING)
    assigned_agent: str = Field(default="")
    completion_evidence: str = Field(default="")
    completed_at: str = Field(default="")
    phase: str = Field(default="")


# ─── ReAct Turn History ────────────────────────────────────────────


class TurnEntry(BaseModel):
    """A single turn in an agent's ReAct loop."""

    iteration: int = Field(default=0)
    reasoning: str = Field(default="")
    command: str = Field(default="")
    channel: str = Field(default="local")
    target_host: str = Field(default="")
    output: str = Field(default="")
    success: bool = Field(default=False)
    error: str = Field(default="")
    mitre_technique: str = Field(default="")


# ─── Conductor Orders ──────────────────────────────────────────────


class ConductorOrder(BaseModel):
    """An order from Bhishma (conductor) to a specific agent."""

    agent: str = Field(description="Agent to deploy: sahadeva, yudhishthira, arjuna, etc.")
    mission: str = Field(description="Specific instructions for this agent")
    targets: list[str] = Field(default_factory=list, description="Target IPs for this mission")
    credentials_to_use: list[str] = Field(default_factory=list, description="Suggested credentials")
    preferred_channel: str = Field(default="auto", description="Execution channel preference")
    max_iterations: int = Field(default=8, description="Max ReAct loop iterations")
    priority: str = Field(default="normal", description="critical, high, normal, low")
    context: str = Field(default="", description="Why this order matters right now")


# ─── APT Actor Model ───────────────────────────────────────────────


class ActorBehavior(BaseModel):
    """Behavioral profile of an APT actor."""

    noise_level: str = Field(default="medium", description="low, medium, high")
    dwell_time: str = Field(default="medium", description="short, medium, long")
    preferred_hours: str = Field(default="any", description="business, night, weekend, any")


class ActorProfile(BaseModel):
    """Full APT Actor profile."""

    name: str = Field(default="")
    aliases: list[str] = Field(default_factory=list)
    origin: str = Field(default="")
    sophistication: str = Field(default="medium")
    mandiant_id: str = Field(default="", description="e.g., UNC2452, APT29")
    behavior: ActorBehavior = Field(default_factory=ActorBehavior)
    preferred_techniques: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Mapping of tactic to preferred MITRE technique IDs",
    )
    tool_preferences: list[str] = Field(default_factory=list)
    crowdstrike_signatures: list[str] = Field(default_factory=list)
    description: str = Field(default="")


# ─── Root State ─────────────────────────────────────────────────────


class BishmaState(BaseModel):
    """Shared state flowing through the LangGraph agent graph.

    Every agent reads from and writes to this state, enabling
    true inter-agent coordination and adaptive decision-making.
    """

    # Campaign metadata
    campaign_id: str = Field(default="")
    campaign_name: str = Field(default="")
    apt_actor: str = Field(default="")
    actor_profile: ActorProfile = Field(default_factory=ActorProfile)
    start_time: str = Field(default="")
    end_time: str = Field(default="")

    # Arsenal (Parashurama)
    tool_registry: ToolRegistry = Field(default_factory=ToolRegistry)

    # Target environment (Sahadeva → enriched by all)
    targets: list[Target] = Field(default_factory=list)
    domain_info: DomainInfo = Field(default_factory=DomainInfo)
    discovered_users: list[ADUser] = Field(default_factory=list)
    discovered_shares: list[str] = Field(default_factory=list)
    discovered_services: list[Service] = Field(default_factory=list)

    # Credentials (Arjuna → Bhima/Ashwatthama)
    credentials: list[Credential] = Field(default_factory=list)
    compromised_accounts: list[CompromisedAccount] = Field(default_factory=list)

    # Flags / artifacts captured
    flags: list[Flag] = Field(default_factory=list)

    # Attack progress
    current_phase: str = Field(default="init")
    objectives: list[Objective] = Field(default_factory=list)
    completed_phases: list[str] = Field(default_factory=list)
    completed_objectives: list[str] = Field(default_factory=list)
    failed_objectives: list[str] = Field(default_factory=list)

    # Conductor state
    conductor_reasoning: str = Field(default="", description="Bhishma's current strategic thinking")
    conductor_orders: list[ConductorOrder] = Field(default_factory=list)
    completed_orders: list[ConductorOrder] = Field(default_factory=list)

    # Command history
    command_log: list[CommandEntry] = Field(default_factory=list)

    # CrowdStrike telemetry
    telemetry_events: list[TelemetryEvent] = Field(default_factory=list)
    edr_detections: list[EDRDetection] = Field(default_factory=list)

    # Kill chain & IR
    attack_chain: list[AttackChainStep] = Field(default_factory=list)
    iocs: list[IOC] = Field(default_factory=list)
    defensive_gaps: list[DefensiveGap] = Field(default_factory=list)
    ir_score: IRTrainingScore = Field(default_factory=IRTrainingScore)

    # Agent coordination
    errors: list[str] = Field(default_factory=list)
    agent_notes: dict[str, str] = Field(default_factory=dict)
    turn_histories: dict[str, list[TurnEntry]] = Field(
        default_factory=dict, description="Per-agent turn histories: agent_name -> turns"
    )

    # Reports
    report_html: str = Field(default="")
    report_json: str = Field(default="")
    attack_navigator_json: str = Field(default="")
    executive_summary: str = Field(default="")
