"""Approval-Gated Command Executor.

Every command requires explicit user approval before execution.
No silent or autonomous command running.
"""

from __future__ import annotations

import subprocess
import uuid
from datetime import datetime

from bishma.state.models import CommandEntry, DetectionStatus
from bishma.utils import agent_log, console, error, info, success, warning


class CommandExecutor:
    """Executes commands with mandatory user approval.

    Three modes:
      - approval: Show command, ask user, execute on approval
      - plan-only: Log commands, never execute
      - autonomous: Execute with guardrails (not recommended)
    """

    def __init__(self, mode: str = "approval", timeout: int = 120) -> None:
        self.mode = mode
        self.timeout = timeout

    def execute(
        self,
        agent: str,
        command: str,
        phase: str = "",
        target_host: str = "",
        tool_used: str = "",
        mitre_tactic: str = "",
        mitre_technique: str = "",
    ) -> CommandEntry:
        """Execute a command with approval gate.

        Args:
            agent: The agent requesting execution.
            command: Shell command to execute.
            phase: Current pentest phase.
            target_host: Target host for the command.
            tool_used: Primary tool being used.
            mitre_tactic: MITRE ATT&CK tactic ID.
            mitre_technique: MITRE ATT&CK technique ID.

        Returns:
            CommandEntry with execution results.
        """
        entry = CommandEntry(
            id=str(uuid.uuid4())[:8],
            timestamp=datetime.utcnow().isoformat(),
            agent=agent,
            phase=phase,
            command=command,
            tool_used=tool_used,
            target_host=target_host,
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique,
        )

        if self.mode == "plan-only":
            return self._plan_only(entry)
        elif self.mode == "approval":
            return self._approval_gated(entry)
        else:
            return self._approval_gated(entry)  # Force approval even in autonomous

    def _plan_only(self, entry: CommandEntry) -> CommandEntry:
        """Log the command but never execute."""
        console.print(f"\n  📋 [bold cyan]PLAN-ONLY[/bold cyan]")
        console.print(f"     Agent:   {entry.agent}")
        console.print(f"     Phase:   {entry.phase}")
        console.print(f"     Command: [cyan]{entry.command}[/cyan]")
        if entry.mitre_technique:
            console.print(f"     MITRE:   {entry.mitre_tactic} / {entry.mitre_technique}")
        console.print(f"     Target:  {entry.target_host}")

        entry.executed = False
        entry.approved = False
        entry.result = "PLAN-ONLY (not executed)"
        return entry

    def _approval_gated(self, entry: CommandEntry) -> CommandEntry:
        """Show command details and ask for user approval."""
        console.print(f"\n  ⚔️  [bold yellow]COMMAND APPROVAL REQUEST[/bold yellow]")
        console.print(f"     Agent:     {entry.agent}")
        console.print(f"     Phase:     {entry.phase}")
        console.print(f"     Target:    {entry.target_host}")
        console.print(f"     Tool:      {entry.tool_used}")

        if entry.mitre_tactic:
            console.print(f"     Tactic:    {entry.mitre_tactic}")
        if entry.mitre_technique:
            console.print(f"     Technique: {entry.mitre_technique}")

        console.print(f"\n     [bold white]Command:[/bold white]")
        console.print(f"     [bold cyan]{entry.command}[/bold cyan]\n")

        response = console.input(
            "     [bold]Execute? (y/n/edit): [/bold]"
        ).strip().lower()

        if response in ("n", "no", "skip"):
            info("Command skipped by operator")
            entry.approved = False
            entry.executed = False
            entry.result = "SKIPPED by operator"
            return entry

        if response in ("e", "edit"):
            new_cmd = console.input("     [bold]Enter modified command: [/bold]").strip()
            if new_cmd:
                entry.command = new_cmd
                entry.notes = "Modified by operator"

        entry.approved = True
        return self._run(entry)

    def _run(self, entry: CommandEntry) -> CommandEntry:
        """Actually execute the command."""
        agent_log(entry.agent.lower(), f"Executing: {entry.command}")

        try:
            result = subprocess.run(
                entry.command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            stdout = result.stdout.strip()
            stderr = result.stderr.strip()
            output = ""
            if stdout:
                output += f"STDOUT:\n{stdout}\n"
            if stderr:
                output += f"STDERR:\n{stderr}\n"

            entry.result = output if output else "(no output)"
            entry.success = result.returncode == 0
            entry.executed = True

            if entry.success:
                success(f"Command completed (exit 0)")
            else:
                warning(f"Command exited with code {result.returncode}")

            # Show truncated output
            if stdout:
                preview = stdout[:300]
                if len(stdout) > 300:
                    preview += "...[truncated]"
                console.print(f"     [dim]{preview}[/dim]")

        except subprocess.TimeoutExpired:
            entry.result = f"TIMEOUT after {self.timeout}s"
            entry.success = False
            entry.executed = True
            error(f"Command timed out after {self.timeout}s")

        except Exception as e:
            entry.result = f"ERROR: {e}"
            entry.success = False
            entry.executed = True
            error(f"Execution failed: {e}")

        return entry
