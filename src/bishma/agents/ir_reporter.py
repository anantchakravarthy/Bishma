"""📊 Sanjaya — The All-Seeing Narrator (IR Training Report Agent).

Sanjaya narrated the entire Kurukshetra war to the blind king
Dhritarashtra. He saw EVERYTHING. This agent generates comprehensive
IR training reports: kill chain timelines, accounts compromised,
strategy analysis, defensive gaps, and MITRE ATT&CK Navigator exports.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from bishma.state.models import (
    BishmaState,
    DefensiveGap,
    DetectionStatus,
    IRTrainingScore,
    Severity,
)
from bishma.utils import agent_log, console, phase_log, success


def _calculate_ir_score(state: BishmaState) -> IRTrainingScore:
    """Calculate the IR training score based on campaign results."""
    total = len(state.command_log)
    detected = sum(
        1 for e in state.command_log
        if e.detection_status == DetectionStatus.DETECTED
    )
    missed = sum(
        1 for e in state.command_log
        if e.detection_status == DetectionStatus.MISSED
    )

    detection_rate = (detected / total * 100) if total > 0 else 0
    evasion_score = 100 - detection_rate

    critical_misses = [
        f"{e.agent}: {e.command[:60]}"
        for e in state.command_log
        if e.detection_status == DetectionStatus.MISSED and e.success
    ]

    # Grade based on detection rate
    if detection_rate >= 90:
        grade = "A"
    elif detection_rate >= 75:
        grade = "B"
    elif detection_rate >= 60:
        grade = "C"
    elif detection_rate >= 40:
        grade = "D"
    else:
        grade = "F"

    # Priority fixes
    fixes = []
    for gap in state.defensive_gaps:
        if not gap.was_detected:
            fixes.append(gap.recommendation)

    return IRTrainingScore(
        total_actions=total,
        detected_actions=detected,
        missed_actions=missed,
        detection_rate=detection_rate,
        evasion_score=evasion_score,
        accounts_compromised=len(state.compromised_accounts),
        persistence_planted=sum(
            1 for f in state.flags if "persistence" in f.flag_type
        ),
        overall_grade=grade,
        critical_misses=critical_misses[:10],
        priority_fixes=fixes[:5],
    )


def _generate_attack_navigator(state: BishmaState) -> str:
    """Generate MITRE ATT&CK Navigator layer JSON."""
    techniques = []
    seen = set()

    for entry in state.command_log:
        if entry.mitre_technique and entry.mitre_technique not in seen:
            seen.add(entry.mitre_technique)

            color = "#ff6666"  # red = missed
            if entry.detection_status == DetectionStatus.DETECTED:
                color = "#66ff66"  # green = detected

            techniques.append({
                "techniqueID": entry.mitre_technique,
                "tactic": entry.mitre_tactic,
                "color": color,
                "comment": f"Agent: {entry.agent} | Status: {entry.detection_status.value}",
                "enabled": True,
                "score": 1 if entry.detection_status == DetectionStatus.DETECTED else 0,
            })

    layer = {
        "name": f"Bishma Campaign: {state.campaign_name}",
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"APT Actor: {state.apt_actor} | "
                       f"Score: {state.ir_score.overall_grade}",
        "filters": {"platforms": ["Windows"]},
        "sorting": 0,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ff6666", "#ffff66", "#66ff66"],
            "minValue": 0,
            "maxValue": 1,
        },
        "legendItems": [
            {"label": "Detected by CrowdStrike", "color": "#66ff66"},
            {"label": "Missed by CrowdStrike", "color": "#ff6666"},
        ],
        "metadata": [
            {"name": "campaign_id", "value": state.campaign_id},
            {"name": "actor", "value": state.apt_actor},
        ],
    }

    return json.dumps(layer, indent=2)


def _generate_cli_report(state: BishmaState) -> None:
    """Print a rich CLI report."""
    score = state.ir_score

    console.print("\n" + "═" * 65)
    console.print("  [bold red]📊 BISHMA — CAMPAIGN DEBRIEF REPORT[/bold red]")
    console.print("═" * 65)

    # Executive Summary
    console.print("\n  [bold]1. EXECUTIVE SUMMARY[/bold]")
    console.print(f"     Campaign:   {state.campaign_name}")
    console.print(f"     APT Actor:  {state.apt_actor}")
    console.print(f"     Duration:   {state.start_time} → {state.end_time}")
    console.print(f"     Actions:    {score.total_actions}")
    console.print(f"     Grade:      [bold]{score.overall_grade}[/bold]")
    console.print(f"     Evasion:    {score.evasion_score:.1f}%")

    # Accounts Compromised
    console.print("\n  [bold]2. ACCOUNTS COMPROMISED[/bold]")
    if state.compromised_accounts:
        for ca in state.compromised_accounts:
            console.print(
                f"     • {ca.username} — {ca.method} "
                f"({ca.privilege_level}) [dim]{ca.agent_responsible}[/dim]"
            )
    else:
        console.print("     [dim]None[/dim]")

    # Flags Captured
    console.print("\n  [bold]3. FLAGS / ARTIFACTS CAPTURED[/bold]")
    if state.flags:
        for flag in state.flags:
            icon = "🔴" if flag.significance == Severity.CRITICAL else "🟡"
            console.print(f"     {icon} {flag.flag_type}: {flag.description}")
    else:
        console.print("     [dim]None[/dim]")

    # Tools Used
    console.print("\n  [bold]4. TOOLS USED[/bold]")
    tools_used = set()
    for entry in state.command_log:
        if entry.tool_used:
            tools_used.add(entry.tool_used)
    for tool in sorted(tools_used):
        console.print(f"     • {tool}")
    if state.tool_registry.tools_installed_during_campaign:
        console.print(
            f"     [yellow]Installed during campaign: "
            f"{', '.join(state.tool_registry.tools_installed_during_campaign)}[/yellow]"
        )

    # Defensive Gaps
    console.print("\n  [bold]5. DEFENSIVE GAPS (IR TRAINING FOCUS)[/bold]")
    for gap in state.defensive_gaps:
        icon = "✅" if gap.was_detected else "❌"
        console.print(f"     {icon} {gap.title}")
        if not gap.was_detected and gap.recommendation:
            console.print(f"       [dim]Fix: {gap.recommendation}[/dim]")

    # Detection Summary
    console.print("\n  [bold]6. DETECTION SUMMARY[/bold]")
    console.print(f"     Total actions:   {score.total_actions}")
    console.print(f"     Detected:        [green]{score.detected_actions}[/green]")
    console.print(f"     Missed:          [red]{score.missed_actions}[/red]")
    console.print(f"     Detection rate:  {score.detection_rate:.1f}%")

    # Priority Fixes
    if score.priority_fixes:
        console.print("\n  [bold]7. PRIORITY FIXES FOR IR TEAM[/bold]")
        for i, fix in enumerate(score.priority_fixes, 1):
            console.print(f"     {i}. {fix}")

    console.print("\n" + "═" * 65 + "\n")


def _generate_json_report(state: BishmaState) -> str:
    """Generate JSON report for SIEM import."""
    report = {
        "campaign": {
            "id": state.campaign_id,
            "name": state.campaign_name,
            "actor": state.apt_actor,
            "start_time": state.start_time,
            "end_time": state.end_time,
        },
        "scoring": state.ir_score.model_dump(),
        "accounts_compromised": [ca.model_dump() for ca in state.compromised_accounts],
        "flags_captured": [f.model_dump() for f in state.flags],
        "defensive_gaps": [g.model_dump() for g in state.defensive_gaps],
        "command_log": [e.model_dump() for e in state.command_log],
        "telemetry_events": [t.model_dump() for t in state.telemetry_events],
        "tools_installed": state.tool_registry.tools_installed_during_campaign,
        "attack_chain": [s.model_dump() for s in state.attack_chain],
        "iocs": [i.model_dump() for i in state.iocs],
    }
    return json.dumps(report, indent=2, default=str)


def run_ir_report(state: BishmaState) -> BishmaState:
    """Generate comprehensive IR training reports. LangGraph node for Sanjaya."""
    phase_log("IR Report Generation — Sanjaya Narrates the War")
    agent_log("sanjaya", "Compiling the complete campaign record...")

    state.end_time = datetime.utcnow().isoformat()

    # Calculate IR score
    state.ir_score = _calculate_ir_score(state)

    # Generate ATT&CK Navigator layer
    state.attack_navigator_json = _generate_attack_navigator(state)

    # Generate JSON report
    state.report_json = _generate_json_report(state)

    # Print CLI report
    _generate_cli_report(state)

    # Save reports to disk
    output_dir = Path("./output") / state.campaign_id
    output_dir.mkdir(parents=True, exist_ok=True)

    # Save JSON
    json_path = output_dir / "campaign_report.json"
    json_path.write_text(state.report_json, encoding="utf-8")
    agent_log("sanjaya", f"JSON report saved: {json_path}")

    # Save ATT&CK Navigator
    nav_path = output_dir / "attack_navigator.json"
    nav_path.write_text(state.attack_navigator_json, encoding="utf-8")
    agent_log("sanjaya", f"ATT&CK Navigator layer saved: {nav_path}")

    # Save timeline CSV
    csv_lines = ["timestamp,agent,phase,command,tool,target,mitre_technique,detected"]
    for entry in state.command_log:
        csv_lines.append(
            f"{entry.timestamp},{entry.agent},{entry.phase},"
            f'"{entry.command[:100]}",{entry.tool_used},{entry.target_host},'
            f"{entry.mitre_technique},{entry.detection_status.value}"
        )
    csv_path = output_dir / "timeline.csv"
    csv_path.write_text("\n".join(csv_lines), encoding="utf-8")
    agent_log("sanjaya", f"Timeline CSV saved: {csv_path}")

    success(f"All reports saved to {output_dir}")
    agent_log(
        "sanjaya",
        f"Campaign grade: {state.ir_score.overall_grade} | "
        f"Evasion: {state.ir_score.evasion_score:.1f}% | "
        f"Accounts compromised: {len(state.compromised_accounts)}",
    )

    return state
