"""WinRM execution channel — run PowerShell remotely on Windows targets."""

from __future__ import annotations

import socket

from bishma.execution.channels.base import ChannelResult, ExecutionChannel


class WinRMChannel(ExecutionChannel):
    """Execute commands on remote Windows hosts via WinRM (PowerShell Remoting)."""

    channel_name = "winrm"

    def __init__(self, port: int = 5985, use_ssl: bool = False) -> None:
        self.port = port
        self.use_ssl = use_ssl

    def execute(
        self,
        command: str,
        target_host: str = "",
        credential: str = "",
        password: str = "",
        timeout: int = 120,
    ) -> ChannelResult:
        if not target_host:
            return ChannelResult(
                success=False,
                channel_used="winrm",
                error_message="WinRM requires a target_host",
                raw_output="ERROR: No target_host specified for WinRM channel",
            )

        try:
            import winrm
        except ImportError:
            return ChannelResult(
                success=False,
                channel_used="winrm",
                error_message="pywinrm not installed. Run: pip install pywinrm",
                raw_output="ERROR: pywinrm not installed",
            )

        # Parse credential (domain\\user format)
        auth_user = credential or ""
        auth_pass = password or ""

        protocol = "https" if self.use_ssl else "http"
        url = f"{protocol}://{target_host}:{self.port}/wsman"

        try:
            # Try NTLM transport first
            session = winrm.Session(
                url,
                auth=(auth_user, auth_pass),
                transport="ntlm",
                server_cert_validation="ignore",
                read_timeout_sec=timeout,
                operation_timeout_sec=timeout - 5,
            )
            result = session.run_ps(command)

            stdout = result.std_out.decode("utf-8", errors="replace") if result.std_out else ""
            stderr = result.std_err.decode("utf-8", errors="replace") if result.std_err else ""
            combined = stdout
            if stderr:
                combined += "\n" + stderr

            return ChannelResult(
                stdout=stdout,
                stderr=stderr,
                return_code=result.status_code,
                success=result.status_code == 0,
                channel_used="winrm",
                raw_output=combined,
            )
        except Exception as e:
            err_str = str(e)
            # Try Kerberos as fallback
            try:
                session = winrm.Session(
                    url,
                    auth=(auth_user, auth_pass),
                    transport="kerberos",
                    server_cert_validation="ignore",
                    read_timeout_sec=timeout,
                    operation_timeout_sec=timeout - 5,
                )
                result = session.run_ps(command)
                stdout = result.std_out.decode("utf-8", errors="replace") if result.std_out else ""
                stderr = result.std_err.decode("utf-8", errors="replace") if result.std_err else ""

                return ChannelResult(
                    stdout=stdout,
                    stderr=stderr,
                    return_code=result.status_code,
                    success=result.status_code == 0,
                    channel_used="winrm",
                    raw_output=stdout + ("\n" + stderr if stderr else ""),
                )
            except Exception:
                return ChannelResult(
                    success=False,
                    channel_used="winrm",
                    error_message=f"WinRM failed (NTLM and Kerberos): {err_str[:300]}",
                    raw_output=f"ERROR: WinRM connection failed to {target_host}: {err_str[:500]}",
                )

    def is_available(self, target_host: str = "") -> bool:
        if not target_host:
            return False
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            result = sock.connect_ex((target_host, self.port))
            sock.close()
            return result == 0
        except Exception:
            return False
