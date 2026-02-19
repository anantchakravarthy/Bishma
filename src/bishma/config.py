"""Bishma Configuration — Secure, env-var-driven configuration management.

All secrets loaded from environment variables. No hardcoded API keys.
"""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field


class ClaudeConfig(BaseModel):
    """Anthropic Claude API configuration."""

    api_key: str = Field(default="", description="Claude API key (from BISHMA_CLAUDE_API_KEY)")
    model: str = Field(default="claude-sonnet-4-20250514", description="Claude model")
    temperature: float = Field(default=0.35, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=100, le=8192)


class GroqConfig(BaseModel):
    """Groq API configuration."""

    api_key: str = Field(default="", description="Groq API key (from BISHMA_GROQ_API_KEY)")
    model: str = Field(default="llama-3.3-70b-versatile", description="Groq model")
    temperature: float = Field(default=0.35, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=100, le=8192)


class ExecutionConfig(BaseModel):
    """Command execution configuration."""

    mode: str = Field(
        default="approval",
        description="Execution mode: 'approval' (ask before each), 'plan-only', or 'autonomous'",
    )
    timeout_seconds: int = Field(default=120, description="Command timeout")
    min_delay: int = Field(default=30, description="Minimum jitter delay between actions (secs)")
    max_delay: int = Field(default=120, description="Maximum jitter delay between actions (secs)")


class CrowdStrikeConfig(BaseModel):
    """CrowdStrike integration configuration."""

    simulate: bool = Field(default=True, description="Generate simulated CS telemetry")
    live_detection: bool = Field(default=False, description="Detect live CS Falcon agent")
    falcon_sensor_path: str = Field(
        default="/opt/CrowdStrike", description="Path to CrowdStrike Falcon on target"
    )


class OutputConfig(BaseModel):
    """Report output configuration."""

    directory: str = Field(default="./output", description="Report output directory")
    html_report: bool = Field(default=True)
    json_report: bool = Field(default=True)
    attack_navigator: bool = Field(default=True, description="MITRE ATT&CK Navigator export")
    csv_timeline: bool = Field(default=True)
    cli_report: bool = Field(default=True)


class VyasaConfig(BaseModel):
    """Vyasa agent configuration (Intelligence, Payloads, Exploitation)."""

    mandiant_api_key: str = Field(default="", description="Mandiant Advantage API key (optional)")
    mitre_cache_ttl_hours: int = Field(default=24, description="MITRE data cache TTL in hours")
    msf_host: str = Field(default="127.0.0.1", description="Metasploit RPC host")
    msf_port: int = Field(default=55553, description="Metasploit RPC port")
    msf_password: str = Field(default="", description="Metasploit RPC password")
    msf_ssl: bool = Field(default=True)
    sliver_config: str = Field(default="", description="Path to Sliver operator config file")
    stager_port: int = Field(default=8443, description="HTTP payload stager port")
    enable_intelligence: bool = Field(default=True, description="Fetch MITRE/Mandiant intel")
    enable_stager: bool = Field(default=True, description="Start HTTP payload stager")


class LoggingConfig(BaseModel):
    """Logging configuration."""

    directory: str = Field(default="./logs")
    prefix: str = Field(default="bishma_campaign")
    siem_format: bool = Field(default=True, description="SIEM-parseable JSON logging")


class BishmaConfig(BaseModel):
    """Root configuration for Bishma."""

    claude: ClaudeConfig = Field(default_factory=ClaudeConfig)
    groq: GroqConfig = Field(default_factory=GroqConfig)
    execution: ExecutionConfig = Field(default_factory=ExecutionConfig)
    crowdstrike: CrowdStrikeConfig = Field(default_factory=CrowdStrikeConfig)
    vyasa: VyasaConfig = Field(default_factory=VyasaConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    verbose: bool = Field(default=False)
    primary_llm: str = Field(
        default="claude", description="Primary LLM: 'claude' or 'groq'"
    )


def load_config() -> BishmaConfig:
    """Load configuration with environment variable overrides.

    Environment variables use BISHMA_ prefix:
        BISHMA_CLAUDE_API_KEY, BISHMA_GROQ_API_KEY,
        BISHMA_EXECUTION_MODE, BISHMA_PRIMARY_LLM, etc.

    Returns:
        Validated BishmaConfig instance.
    """
    config = BishmaConfig()

    # --- API Keys (REQUIRED from env vars) ---
    claude_key = os.environ.get("BISHMA_CLAUDE_API_KEY") or os.environ.get("ANTHROPIC_API_KEY", "")
    groq_key = os.environ.get("BISHMA_GROQ_API_KEY") or os.environ.get("GROQ_API_KEY", "")
    config.claude.api_key = claude_key
    config.groq.api_key = groq_key

    # --- Model overrides ---
    if val := os.environ.get("BISHMA_CLAUDE_MODEL"):
        config.claude.model = val
    if val := os.environ.get("BISHMA_GROQ_MODEL"):
        config.groq.model = val
    if val := os.environ.get("BISHMA_PRIMARY_LLM"):
        config.primary_llm = val

    # --- Execution ---
    if val := os.environ.get("BISHMA_EXECUTION_MODE"):
        config.execution.mode = val

    # --- CrowdStrike ---
    if os.environ.get("BISHMA_CS_LIVE_DETECTION", "").lower() == "true":
        config.crowdstrike.live_detection = True
    if os.environ.get("BISHMA_CS_SIMULATE", "").lower() == "false":
        config.crowdstrike.simulate = False

    # --- Verbose ---
    if os.environ.get("BISHMA_VERBOSE", "").lower() == "true":
        config.verbose = True

    # --- Output ---
    if val := os.environ.get("BISHMA_OUTPUT_DIR"):
        config.output.directory = val

    # --- Vyasa (Intelligence, Payloads, Exploitation) ---
    if val := os.environ.get("BISHMA_MANDIANT_API_KEY"):
        config.vyasa.mandiant_api_key = val
    if val := os.environ.get("BISHMA_MSF_PASSWORD"):
        config.vyasa.msf_password = val
    if val := os.environ.get("BISHMA_MSF_HOST"):
        config.vyasa.msf_host = val
    if val := os.environ.get("BISHMA_MSF_PORT"):
        config.vyasa.msf_port = int(val)
    if val := os.environ.get("BISHMA_SLIVER_CONFIG"):
        config.vyasa.sliver_config = val
    if val := os.environ.get("BISHMA_STAGER_PORT"):
        config.vyasa.stager_port = int(val)

    return config
