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
    max_rounds: int = typer.Option(
        20,
        "--max-rounds", "-r",
        help="Maximum conductor rounds",
    ),
) -> None:
    """Run an APT emulation campaign."""
    import uuid
    from datetime import datetime

    from bishma.actors.loader import load_actor_profile
    from bishma.agents.conductor import BishmaConductor
    from bishma.config import load_config
    from bishma.execution.executor import CommandExecutor
    from bishma.parsers.campaign_parser import load_campaign
    from bishma.state.models import (
        BishmaState,
        DomainInfo,
        Objective,
        ObjectiveStatus,
        Target,
    )
    from bishma.utils import phase_log, print_banner

    # Load config
    config = load_config()
    if dry_run:
        config.execution.mode = "plan-only"
    elif mode:
        config.execution.mode = mode

    # Load campaign
    camp_data = load_campaign(campaign)
    actor_name = camp_data.get("actor", actor)

    print_banner()
    phase_log("Campaign Initialization")

    # Build actor profile
    actor_profile = load_actor_profile(actor_name)

    # Build targets with full metadata
    parsed_targets = [
        Target(
            ip=t["ip"],
            hostname=t.get("hostname", ""),
            role=t.get("role", ""),
            notes=t.get("notes", ""),
        )
        for t in camp_data["targets"]
    ]

    # Seed domain info from targets
    domains = {t.get("domain", "") for t in camp_data["targets"] if t.get("domain")}
    domain_controllers = [t["ip"] for t in camp_data["targets"] if t.get("role") == "domain_controller"]
    primary_domain = next(
        (t.get("domain", "") for t in camp_data["targets"] if t.get("role") == "domain_controller"),
        "",
    )
    trusts = [d for d in domains if d != primary_domain and d]

    domain_info = DomainInfo(
        domain_name=primary_domain,
        domain_controllers=domain_controllers,
        trusts=trusts,
    )

    # Build objectives
    raw_objectives = camp_data.get("objectives", [])
    objectives = [
        Objective(id=f"obj_{i}", description=desc, status=ObjectiveStatus.PENDING)
        for i, desc in enumerate(raw_objectives)
    ]

    # Build initial state
    initial_state = BishmaState(
        campaign_id=str(uuid.uuid4())[:8],
        campaign_name=camp_data.get("name", campaign.stem),
        apt_actor=actor_name,
        actor_profile=actor_profile,
        start_time=datetime.utcnow().isoformat(),
        targets=parsed_targets,
        objectives=objectives,
        domain_info=domain_info,
    )

    # Initialize LLM (supports Claude, Gemini, Grok, Groq)
    from bishma.config import build_llm

    try:
        llm = build_llm(config)
        console.print(f"  [bold]LLM:[/bold] {config.primary_llm} ({getattr(getattr(config, config.primary_llm), 'model', '?')})")
    except RuntimeError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)

    # Initialize executor
    executor = CommandExecutor(
        mode=config.execution.mode,
        timeout=config.execution.timeout_seconds,
    )

    # Seed known credentials from campaign ethical section
    # (campaigns may specify known creds for training)
    ethical = camp_data.get("ethical", {})
    if ethical.get("training_exercise"):
        console.print("  [dim]Training exercise mode — conductor will discover credentials[/dim]")

    # Launch the conductor
    conductor = BishmaConductor(
        llm=llm,
        executor=executor,
        max_rounds=max_rounds,
    )

    final_state = conductor.run_campaign(initial_state)

    # Summary
    console.print()
    phase_log("Campaign Summary")
    console.print(f"  Commands executed: {sum(1 for e in final_state.command_log if e.executed)}")
    console.print(f"  Credentials captured: {len(final_state.credentials)}")
    console.print(f"  Accounts compromised: {len(final_state.compromised_accounts)}")
    if final_state.objectives:
        completed = sum(1 for o in final_state.objectives if o.status == "completed")
        console.print(f"  Objectives: {completed}/{len(final_state.objectives)}")
    console.print(f"  Errors: {len(final_state.errors)}")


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
