"""Bishma Configuration — Secure, env-var-driven configuration management.

All secrets loaded from environment variables. No hardcoded API keys.
Supports: Claude, Groq, Gemini, xAI Grok.
"""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field


class ClaudeConfig(BaseModel):
    """Anthropic Claude API configuration."""

    api_key: str = Field(default="", description="Claude API key")
    model: str = Field(default="claude-sonnet-4-20250514", description="Claude model")
    temperature: float = Field(default=0.35, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=100, le=8192)


class GroqConfig(BaseModel):
    """Groq API configuration."""

    api_key: str = Field(default="", description="Groq API key")
    model: str = Field(default="llama-3.3-70b-versatile", description="Groq model")
    temperature: float = Field(default=0.35, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=100, le=8192)


class GeminiConfig(BaseModel):
    """Google Gemini API configuration."""

    api_key: str = Field(default="", description="Google AI API key")
    model: str = Field(default="gemini-2.5-flash", description="Gemini model")
    temperature: float = Field(default=0.35, ge=0.0, le=2.0)
    max_tokens: int = Field(default=8192, ge=100, le=65536)


class XAIConfig(BaseModel):
    """xAI Grok API configuration."""

    api_key: str = Field(default="", description="xAI API key")
    model: str = Field(default="grok-3", description="Grok model")
    temperature: float = Field(default=0.35, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=100, le=131072)


class ExecutionConfig(BaseModel):
    """Command execution configuration."""

    mode: str = Field(
        default="approval",
        description="Execution mode: 'approval' (ask before each), 'plan-only', or 'autonomous'",
    )
    timeout_seconds: int = Field(default=120, description="Command timeout")
    min_delay: int = Field(default=5, description="Minimum jitter delay between actions (secs)")
    max_delay: int = Field(default=15, description="Maximum jitter delay between actions (secs)")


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
    gemini: GeminiConfig = Field(default_factory=GeminiConfig)
    xai: XAIConfig = Field(default_factory=XAIConfig)
    execution: ExecutionConfig = Field(default_factory=ExecutionConfig)
    crowdstrike: CrowdStrikeConfig = Field(default_factory=CrowdStrikeConfig)
    vyasa: VyasaConfig = Field(default_factory=VyasaConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    verbose: bool = Field(default=False)
    primary_llm: str = Field(
        default="claude",
        description="Primary LLM: 'claude', 'groq', 'gemini', or 'xai'",
    )


def load_config() -> BishmaConfig:
    """Load configuration with environment variable overrides.

    Environment variables use BISHMA_ prefix:
        BISHMA_CLAUDE_API_KEY, BISHMA_GROQ_API_KEY,
        BISHMA_GEMINI_API_KEY, BISHMA_XAI_API_KEY,
        BISHMA_EXECUTION_MODE, BISHMA_PRIMARY_LLM, etc.

    Also checks standard env vars:
        ANTHROPIC_API_KEY, GROQ_API_KEY, GOOGLE_API_KEY, XAI_API_KEY

    Returns:
        Validated BishmaConfig instance.
    """
    config = BishmaConfig()

    # --- API Keys ---
    config.claude.api_key = (
        os.environ.get("BISHMA_CLAUDE_API_KEY")
        or os.environ.get("ANTHROPIC_API_KEY", "")
    )
    config.groq.api_key = (
        os.environ.get("BISHMA_GROQ_API_KEY")
        or os.environ.get("GROQ_API_KEY", "")
    )
    config.gemini.api_key = (
        os.environ.get("BISHMA_GEMINI_API_KEY")
        or os.environ.get("GOOGLE_API_KEY", "")
    )
    config.xai.api_key = (
        os.environ.get("BISHMA_XAI_API_KEY")
        or os.environ.get("XAI_API_KEY", "")
    )

    # --- Model overrides ---
    if val := os.environ.get("BISHMA_CLAUDE_MODEL"):
        config.claude.model = val
    if val := os.environ.get("BISHMA_GROQ_MODEL"):
        config.groq.model = val
    if val := os.environ.get("BISHMA_GEMINI_MODEL"):
        config.gemini.model = val
    if val := os.environ.get("BISHMA_XAI_MODEL"):
        config.xai.model = val
    if val := os.environ.get("BISHMA_PRIMARY_LLM"):
        config.primary_llm = val

    # --- Auto-detect primary LLM if not explicitly set ---
    if not os.environ.get("BISHMA_PRIMARY_LLM"):
        if config.claude.api_key:
            config.primary_llm = "claude"
        elif config.gemini.api_key:
            config.primary_llm = "gemini"
        elif config.xai.api_key:
            config.primary_llm = "xai"
        elif config.groq.api_key:
            config.primary_llm = "groq"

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


def build_llm(config: BishmaConfig):
    """Build the LLM instance based on configuration.

    Returns a LangChain chat model ready for use.
    Raises RuntimeError if no LLM is configured.
    """
    llm_type = config.primary_llm

    if llm_type == "claude" and config.claude.api_key:
        from langchain_anthropic import ChatAnthropic
        return ChatAnthropic(
            model=config.claude.model,
            api_key=config.claude.api_key,
            temperature=config.claude.temperature,
            max_tokens=config.claude.max_tokens,
        )

    if llm_type == "gemini" and config.gemini.api_key:
        from langchain_google_genai import ChatGoogleGenerativeAI
        return ChatGoogleGenerativeAI(
            model=config.gemini.model,
            google_api_key=config.gemini.api_key,
            temperature=config.gemini.temperature,
            max_output_tokens=config.gemini.max_tokens,
        )

    if llm_type == "xai" and config.xai.api_key:
        from langchain_xai import ChatXAI
        return ChatXAI(
            model=config.xai.model,
            xai_api_key=config.xai.api_key,
            temperature=config.xai.temperature,
            max_tokens=config.xai.max_tokens,
        )

    if llm_type == "groq" and config.groq.api_key:
        from langchain_groq import ChatGroq
        return ChatGroq(
            model=config.groq.model,
            api_key=config.groq.api_key,
            temperature=config.groq.temperature,
            max_tokens=config.groq.max_tokens,
        )

    # Fallback: try any available key
    for fallback_llm in ["claude", "gemini", "xai", "groq"]:
        if fallback_llm != llm_type:
            key_attr = getattr(config, fallback_llm, None)
            if key_attr and getattr(key_attr, "api_key", ""):
                config.primary_llm = fallback_llm
                return build_llm(config)

    raise RuntimeError(
        "No LLM configured. Set one of:\n"
        "  ANTHROPIC_API_KEY     (Claude)\n"
        "  GOOGLE_API_KEY        (Gemini)\n"
        "  XAI_API_KEY           (Grok)\n"
        "  GROQ_API_KEY          (Groq/Llama)"
    )
