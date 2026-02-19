"""Bishma Utilities — Rich console theming, ASCII art, and agent logging."""

from __future__ import annotations

from rich.console import Console
from rich.theme import Theme

# ─── Bishma War Theme ───────────────────────────────────────────────
BISHMA_THEME = Theme(
    {
        "info": "cyan",
        "success": "bold green",
        "warning": "bold yellow",
        "error": "bold red",
        "agent": "bold magenta",
        "phase": "bold blue",
        "target": "bold white on red",
        "credential": "bold yellow on black",
        "evasion": "italic dim green",
        "detected": "bold red",
        "missed": "bold green",
    }
)

console = Console(theme=BISHMA_THEME)

# ─── ASCII Art Banner ───────────────────────────────────────────────
BISHMA_BANNER = r"""
    ██████╗ ██╗███████╗██╗  ██╗███╗   ███╗ █████╗
    ██╔══██╗██║██╔════╝██║  ██║████╗ ████║██╔══██╗
    ██████╔╝██║███████╗███████║██╔████╔██║███████║
    ██╔══██╗██║╚════██║██╔══██║██║╚██╔╝██║██╔══██║
    ██████╔╝██║███████║██║  ██║██║ ╚═╝ ██║██║  ██║
    ╚═════╝ ╚═╝╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝
                    P I T A M A H A
"""

# ─── Agent Registry ─────────────────────────────────────────────────
AGENT_NAMES: dict[str, dict[str, str]] = {
    "bhishma": {
        "emoji": "🎭",
        "name": "Bhishma",
        "title": "The Grand Commander",
        "role": "Orchestrator",
    },
    "parashurama": {
        "emoji": "⚒️",
        "name": "Parashurama",
        "title": "The Weapon Master",
        "role": "Arsenal Manager",
    },
    "sahadeva": {
        "emoji": "🔭",
        "name": "Sahadeva",
        "title": "The Astrologer-Seer",
        "role": "Recon Agent",
    },
    "nakula": {
        "emoji": "🗝️",
        "name": "Nakula",
        "title": "The Master of Disguise",
        "role": "Initial Access",
    },
    "yudhishthira": {
        "emoji": "📜",
        "name": "Yudhishthira",
        "title": "The Righteous King",
        "role": "AD Enumeration",
    },
    "arjuna": {
        "emoji": "⚡",
        "name": "Arjuna",
        "title": "The Supreme Archer",
        "role": "Credential Harvester",
    },
    "bhima": {
        "emoji": "🐍",
        "name": "Bhima",
        "title": "The Unstoppable Force",
        "role": "Privilege Escalation",
    },
    "ashwatthama": {
        "emoji": "🦅",
        "name": "Ashwatthama",
        "title": "The Immortal Night Stalker",
        "role": "Lateral Movement",
    },
    "drona": {
        "emoji": "🔥",
        "name": "Drona",
        "title": "The Supreme Strategist",
        "role": "Persistence & Evasion",
    },
    "sanjaya": {
        "emoji": "📊",
        "name": "Sanjaya",
        "title": "The All-Seeing Narrator",
        "role": "IR Report Generator",
    },
    "vyasa": {
        "emoji": "📖",
        "name": "Vyasa",
        "title": "The Omniscient Chronicler",
        "role": "Intelligence, Payloads & Exploitation",
    },
}


def agent_log(agent_key: str, message: str) -> None:
    """Print a styled agent log message."""
    agent = AGENT_NAMES.get(agent_key, {"emoji": "❓", "name": agent_key, "title": ""})
    console.print(
        f"  {agent['emoji']} [agent]{agent['name']}[/agent] "
        f"([dim]{agent['title']}[/dim]): {message}"
    )


def phase_log(phase: str) -> None:
    """Print a phase transition."""
    console.print(f"\n  [phase]━━━ {phase.upper()} ━━━[/phase]\n")


def print_banner() -> None:
    """Display the Bishma ASCII banner."""
    console.print(f"[bold red]{BISHMA_BANNER}[/bold red]")
    console.print(
        "    [bold]⚔️  Multi-Agent APT Emulation System  ⚔️[/bold]",
        justify="center",
    )
    console.print(
        '    [dim]"The Grand Commander of the Kurukshetra"[/dim]\n',
        justify="center",
    )


def success(message: str) -> None:
    """Print a success message."""
    console.print(f"  [success]✅ {message}[/success]")


def warning(message: str) -> None:
    """Print a warning message."""
    console.print(f"  [warning]⚠️  {message}[/warning]")


def error(message: str) -> None:
    """Print an error message."""
    console.print(f"  [error]❌ {message}[/error]")


def info(message: str) -> None:
    """Print an info message."""
    console.print(f"  [info]ℹ️  {message}[/info]")


def detected(message: str) -> None:
    """Print a CrowdStrike detection alert."""
    console.print(f"  [detected]🚨 DETECTED: {message}[/detected]")


def evaded(message: str) -> None:
    """Print an evasion success."""
    console.print(f"  [missed]👻 EVADED: {message}[/missed]")
