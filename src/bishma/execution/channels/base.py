"""Base execution channel interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, Field


class ChannelResult(BaseModel):
    """Result from executing a command via any channel."""

    stdout: str = Field(default="")
    stderr: str = Field(default="")
    return_code: int = Field(default=-1)
    success: bool = Field(default=False)
    channel_used: str = Field(default="")
    raw_output: str = Field(default="", description="Full combined output for LLM feedback")
    error_message: str = Field(default="")


class ExecutionChannel(ABC):
    """Abstract base for all execution channels."""

    channel_name: str = "base"

    @abstractmethod
    def execute(
        self,
        command: str,
        target_host: str = "",
        credential: str = "",
        password: str = "",
        timeout: int = 120,
    ) -> ChannelResult:
        """Execute a command and return the result."""
        ...

    @abstractmethod
    def is_available(self, target_host: str = "") -> bool:
        """Check if this channel can reach the target."""
        ...
