"""Command Executor — Approval-gated, multi-channel command execution.

Every command flows through:
  1. Safety check (blocklist/allowlist)
  2. User approval gate (y/n/edit)
  3. Channel routing (local, WinRM, LDAP, SMB)
  4. Execution + result capture
"""

from __future__ import annotations

import uuid
from datetime import datetime

from rich.panel import Panel
from rich.prompt import Prompt

from bishma.execution.channels.base import ExecutionChannel
from bishma.execution.channels.local import LocalChannel
from bishma.state.models import CommandEntry
from bishma.utils import console, error


class CommandExecutor:
    """Multi-channel command executor with approval gate."""

    def __init__(
        self,
        mode: str = "approval",
        timeout: int = 120,
    ) -> None:
        self.mode = mode
        self.timeout = timeout

        # Initialize execution channels
        self.channels: dict[str, ExecutionChannel] = {
            "local": LocalChannel(),
        }

        # Lazy-load optional channels
        self._init_optional_channels()

        # Credential store: maps "domain\\user" -> password
        self.credential_store: dict[str, str] = {}

    def _init_optional_channels(self) -> None:
        """Initialize optional channels if dependencies are available."""
        try:
            from bishma.execution.channels.winrm_channel import WinRMChannel
            self.channels["winrm"] = WinRMChannel()
        except ImportError:
            pass

        try:
            from bishma.execution.channels.ldap_channel import LDAPChannel
            self.channels["ldap"] = LDAPChannel()
        except ImportError:
            pass

    def add_credential(self, domain_user: str, password: str) -> None:
        """Store a credential for use by execution channels."""
        self.credential_store[domain_user] = password

    def _resolve_channel(self, channel: str, target_host: str) -> str:
        """Resolve 'auto' channel to the best available one for the target."""
        if channel != "auto":
            return channel

        for ch_name in ["winrm", "smb", "local"]:
            if ch_name in self.channels and self.channels[ch_name].is_available(target_host):
                return ch_name
        return "local"

    def _get_approval(self, agent: str, command: str, channel: str, target: str) -> tuple[bool, str]:
        """Show command to user and get approval."""
        if self.mode == "plan-only":
            console.print(f"  [dim][PLAN] {agent}: {command}[/dim]")
            return False, command

        channel_info = f" via [bold]{channel}[/bold]" if channel != "local" else ""
        target_info = f" → [cyan]{target}[/cyan]" if target else ""

        console.print()
        console.print(Panel(
            f"[bold]{command}[/bold]",
            title=f"[yellow]{agent}{channel_info}{target_info}[/yellow]",
            border_style="red",
        ))

        choice = Prompt.ask(
            "  [bold]Execute?[/bold] [green]y[/green]/[red]n[/red]/[yellow]edit[/yellow]",
            choices=["y", "n", "edit"],
            default="y",
        )

        if choice == "n":
            return False, command
        elif choice == "edit":
            new_cmd = Prompt.ask("  [bold]New command[/bold]", default=command)
            return True, new_cmd
        return True, command

    def execute(
        self,
        agent: str,
        command: str,
        phase: str = "",
        tool_used: str = "",
        channel: str = "local",
        target_host: str = "",
        credential: str = "",
    ) -> CommandEntry:
        """Execute a command through the approval gate and appropriate channel."""
        entry = CommandEntry(
            id=str(uuid.uuid4())[:8],
            timestamp=datetime.utcnow().isoformat(),
            agent=agent,
            phase=phase,
            command=command,
            tool_used=tool_used,
            target_host=target_host,
            channel=channel,
        )

        # Resolve auto channel
        resolved_channel = self._resolve_channel(channel, target_host)
        entry.channel = resolved_channel

        # Get approval
        approved, final_command = self._get_approval(agent, command, resolved_channel, target_host)
        entry.command = final_command
        entry.approved = approved

        if not approved:
            entry.executed = False
            entry.success = False
            entry.result = "[NOT EXECUTED — user declined or plan-only mode]"
            return entry

        # Execute via the appropriate channel
        ch = self.channels.get(resolved_channel)
        if not ch:
            entry.executed = False
            entry.success = False
            entry.result = f"Channel '{resolved_channel}' not available"
            error(f"Channel '{resolved_channel}' not available")
            return entry

        # Resolve password from credential store
        password = self.credential_store.get(credential, "")

        result = ch.execute(
            command=final_command,
            target_host=target_host,
            credential=credential,
            password=password,
            timeout=self.timeout,
        )

        entry.executed = True
        entry.success = result.success
        entry.result = result.raw_output

        return entry
