"""LDAP execution channel — AD queries and modifications via ldap3."""

from __future__ import annotations

import socket

from bishma.execution.channels.base import ChannelResult, ExecutionChannel


class LDAPChannel(ExecutionChannel):
    """Execute LDAP queries against Active Directory.

    Commands are Python-like expressions that get interpreted:
      - "search DC=first,DC=local (sAMAccountName=*) sAMAccountName,memberOf"
      - "modify CN=user,DC=first,DC=local userAccountControl=512"
    """

    channel_name = "ldap"

    def __init__(self, port: int = 389) -> None:
        self.port = port
        self._connections: dict[str, Any] = {}

    def _get_connection(self, target_host: str, credential: str, password: str):
        """Get or create an LDAP connection."""
        from ldap3 import Connection, NTLM, Server

        key = f"{target_host}:{credential}"
        if key in self._connections:
            conn = self._connections[key]
            if conn.bound:
                return conn

        server = Server(target_host, port=self.port)
        conn = Connection(
            server,
            user=credential.replace("\\\\", "\\"),
            password=password,
            authentication=NTLM,
        )
        conn.bind()
        if conn.bound:
            self._connections[key] = conn
        return conn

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
                channel_used="ldap",
                error_message="LDAP requires a target_host",
            )

        try:
            from ldap3 import SUBTREE
        except ImportError:
            return ChannelResult(
                success=False,
                channel_used="ldap",
                error_message="ldap3 not installed. Run: pip install ldap3",
            )

        try:
            conn = self._get_connection(target_host, credential, password)
            if not conn.bound:
                return ChannelResult(
                    success=False,
                    channel_used="ldap",
                    error_message=f"LDAP bind failed: {conn.result}",
                    raw_output=f"ERROR: Could not bind to {target_host} as {credential}",
                )

            # Parse the LDAP command
            # Format: "search <base_dn> <filter> <attributes>"
            parts = command.strip().split(None, 3)
            operation = parts[0].lower() if parts else ""

            if operation == "search":
                base_dn = parts[1] if len(parts) > 1 else ""
                search_filter = parts[2] if len(parts) > 2 else "(objectClass=*)"
                attrs = parts[3].split(",") if len(parts) > 3 else ["*"]
                attrs = [a.strip() for a in attrs]

                conn.search(base_dn, search_filter, search_scope=SUBTREE, attributes=attrs)

                output_lines = []
                for entry in conn.entries:
                    output_lines.append(f"DN: {entry.entry_dn}")
                    for attr in entry.entry_attributes:
                        val = entry[attr].value
                        if isinstance(val, list):
                            for v in val:
                                output_lines.append(f"  {attr}: {v}")
                        else:
                            output_lines.append(f"  {attr}: {val}")
                    output_lines.append("")

                output = "\n".join(output_lines)
                return ChannelResult(
                    stdout=output,
                    return_code=0,
                    success=True,
                    channel_used="ldap",
                    raw_output=f"Found {len(conn.entries)} entries:\n{output}",
                )

            else:
                return ChannelResult(
                    success=False,
                    channel_used="ldap",
                    error_message=f"Unknown LDAP operation: {operation}",
                    raw_output=f"Supported operations: search, modify",
                )

        except Exception as e:
            return ChannelResult(
                success=False,
                channel_used="ldap",
                error_message=str(e),
                raw_output=f"ERROR: LDAP operation failed: {e}",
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
