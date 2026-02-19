"""Bishma CLI — Typer-based command-line interface.

Commands:
  bishma run     — Run a campaign from YAML
  bishma actors  — List available APT actor profiles
  bishma scan    — Scan the arsenal only
  bishma version — Show version
"""

from __future__ import annotations

from pathlib import Path

import typer

from bishma import __version__
from bishma.utils import console, print_banner

app = typer.Typer(
    name="bishma",
    help="🏹 Bishma Pitamaha — Multi-Agent APT Emulation System",
    add_completion=False,
)


@app.command()
def run(
    campaign: Path = typer.Argument(
        ...,
        help="Path to campaign YAML file",
        exists=True,
    ),
    actor: str = typer.Option(
        "apt29_cozy_bear",
        "--actor", "-a",
        help="APT actor profile name",
    ),
    mode: str = typer.Option(
        "approval",
        "--mode", "-m",
        help="Execution mode: approval, plan-only, autonomous",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Plan-only mode (no execution)",
    ),
) -> None:
    """Run an APT emulation campaign."""
    from bishma.config import load_config
    from bishma.parsers.campaign_parser import load_campaign
    from bishma.agents.orchestrator import BishmaOrchestrator

    # Load config
    config = load_config()
    if dry_run:
        config.execution.mode = "plan-only"
    elif mode:
        config.execution.mode = mode

    # Load campaign
    camp_data = load_campaign(campaign)
    actor_name = camp_data.get("actor", actor)

    # Create orchestrator and run
    orchestrator = BishmaOrchestrator(config)
    orchestrator.run_campaign(
        campaign_name=camp_data.get("name", campaign.stem),
        actor_name=actor_name,
        targets=camp_data["targets"],
    )


@app.command()
def actors() -> None:
    """List available APT actor profiles."""
    from bishma.actors.loader import list_available_actors, load_actor_profile

    print_banner()
    profiles = list_available_actors()

    if not profiles:
        console.print("  [dim]No actor profiles found.[/dim]")
        return

    console.print("  [bold]Available APT Actor Profiles:[/bold]\n")
    for name in sorted(profiles):
        profile = load_actor_profile(name)
        aliases = ", ".join(profile.aliases[:3]) if profile.aliases else ""
        mandiant = f" [{profile.mandiant_id}]" if profile.mandiant_id else ""
        console.print(
            f"    🎭 [bold]{name}[/bold]{mandiant}"
        )
        console.print(
            f"       {profile.name} ({aliases})"
        )
        console.print(
            f"       Origin: {profile.origin} | "
            f"Noise: {profile.behavior.noise_level} | "
            f"Sophistication: {profile.sophistication}"
        )
        console.print()


@app.command()
def scan() -> None:
    """Scan the arsenal — list installed offensive tools."""
    from bishma.agents.arsenal_manager import run_arsenal_scan
    from bishma.state.models import BishmaState

    print_banner()
    state = BishmaState()
    state = run_arsenal_scan(state)

    installed = [t for t in state.tool_registry.tools if t.installed]
    missing = [t for t in state.tool_registry.tools if not t.installed]

    console.print(f"\n  [bold green]Installed ({len(installed)}):[/bold green]")
    for t in installed:
        console.print(f"    ✅ {t.name} — {t.description}")

    console.print(f"\n  [bold red]Missing ({len(missing)}):[/bold red]")
    for t in missing[:15]:
        console.print(f"    ❌ {t.name} — {t.description}")
    if len(missing) > 15:
        console.print(f"    ... and {len(missing) - 15} more")


@app.command()
def version() -> None:
    """Show Bishma version."""
    console.print(f"  [bold]Bishma Pitamaha[/bold] v{__version__}")


def main() -> None:
    """Entry point."""
    app()
