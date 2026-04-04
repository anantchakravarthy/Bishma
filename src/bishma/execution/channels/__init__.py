"""Execution Channels — Multiple ways to run commands on targets."""

from bishma.execution.channels.base import ChannelResult, ExecutionChannel
from bishma.execution.channels.local import LocalChannel
from bishma.execution.channels.winrm_channel import WinRMChannel
from bishma.execution.channels.ldap_channel import LDAPChannel

__all__ = [
    "ChannelResult",
    "ExecutionChannel",
    "LocalChannel",
    "WinRMChannel",
    "LDAPChannel",
]
