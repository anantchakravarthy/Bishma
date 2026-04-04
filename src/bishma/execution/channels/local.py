"""Local execution channel — runs commands via subprocess on the attack machine."""

from __future__ import annotations

import subprocess

from bishma.execution.channels.base import ChannelResult, ExecutionChannel


class LocalChannel(ExecutionChannel):
    """Execute commands locally via subprocess."""

    channel_name = "local"

    def execute(
        self,
        command: str,
        target_host: str = "",
        credential: str = "",
        password: str = "",
        timeout: int = 120,
    ) -> ChannelResult:
        try:
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            combined = result.stdout
            if result.stderr:
                combined += "\n" + result.stderr

            return ChannelResult(
                stdout=result.stdout,
                stderr=result.stderr,
                return_code=result.returncode,
                success=result.returncode == 0,
                channel_used="local",
                raw_output=combined,
            )
        except subprocess.TimeoutExpired:
            return ChannelResult(
                success=False,
                channel_used="local",
                error_message=f"Command timed out after {timeout}s",
                raw_output=f"TIMEOUT: Command did not complete within {timeout} seconds",
            )
        except Exception as e:
            return ChannelResult(
                success=False,
                channel_used="local",
                error_message=str(e),
                raw_output=f"ERROR: {e}",
            )

    def is_available(self, target_host: str = "") -> bool:
        return True
