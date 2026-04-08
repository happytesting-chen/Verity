"""
ai_services/services/base_service.py
=====================================
Abstract base class that every AI provider service must implement.

All provider-specific service files (claude_service.py, openai_service.py, etc.)
inherit from BaseAIService and override the abstract methods below. This ensures
a uniform interface across providers so routes.py never needs to know which AI
backend is in use.

Usage example (in a concrete subclass):
    from services.base_service import BaseAIService, ChatMessage, AIResponse

    class MyProviderService(BaseAIService):
        def chat(self, messages, **kwargs): ...
        def stream(self, messages, **kwargs): ...
        def count_tokens(self, messages): ...
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Generator, Iterator

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Role(str, Enum):
    """Valid roles for a conversation message."""

    USER = "user"
    ASSISTANT = "assistant"
    SYSTEM = "system"


# ---------------------------------------------------------------------------
# Data transfer objects
# ---------------------------------------------------------------------------


@dataclass
class ChatMessage:
    """
    A single turn in a conversation.

    Attributes:
        role:    Who authored the message (user / assistant / system).
        content: The text content of the message.
    """

    role: Role
    content: str

    def to_dict(self) -> dict:
        """Return a plain dict suitable for passing to provider SDKs."""
        return {"role": self.role.value, "content": self.content}

    @classmethod
    def from_dict(cls, data: dict) -> "ChatMessage":
        """Construct a ChatMessage from a raw dict (e.g. from a JSON request body)."""
        return cls(role=Role(data["role"]), content=data["content"])


@dataclass
class TokenUsage:
    """
    Token consumption for a single API call.

    Attributes:
        input_tokens:  Tokens in the prompt / message history.
        output_tokens: Tokens in the model's reply.
    """

    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        """Sum of input and output tokens."""
        return self.input_tokens + self.output_tokens


@dataclass
class AIResponse:
    """
    Unified response object returned by every provider's chat() method.

    Attributes:
        content:     The model's reply text.
        model:       Model identifier string as reported by the provider.
        provider:    Human-readable provider name (e.g. "anthropic", "openai").
        usage:       Token usage breakdown.
        stop_reason: Why the model stopped generating (e.g. "end_turn", "stop").
        raw:         The unmodified response object from the provider SDK,
                     useful for accessing provider-specific fields.
        metadata:    Arbitrary extra key/value pairs a subclass may populate.
    """

    content: str
    model: str
    provider: str
    usage: TokenUsage = field(default_factory=TokenUsage)
    stop_reason: str | None = None
    raw: object = field(default=None, repr=False)
    metadata: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Abstract base class
# ---------------------------------------------------------------------------


class BaseAIService(ABC):
    """
    Abstract base class for AI provider services.

    Subclasses must implement:
        - chat()         — Single-turn or multi-turn completion.
        - stream()       — Streaming completion as a generator.
        - count_tokens() — Estimate token count for a message list.

    Subclasses may optionally override:
        - health_check() — Lightweight connectivity test.
        - close()        — Release any persistent resources (e.g. HTTP sessions).

    Constructor parameters (all optional, provider subclasses add their own):
        default_model    (str)  : Model identifier to use when none is specified.
        default_max_tokens (int): Maximum output tokens when none is specified.
        timeout          (int)  : HTTP request timeout in seconds.
    """

    def __init__(
        self,
        default_model: str = "",
        default_max_tokens: int = 1024,
        timeout: int = 30,
    ) -> None:
        self.default_model = default_model
        self.default_max_tokens = default_max_tokens
        self.timeout = timeout
        self._logger = logging.getLogger(
            self.__class__.__module__ + "." + self.__class__.__name__
        )
        self._logger.debug(
            "Initialised %s (model=%s, max_tokens=%d)",
            self.__class__.__name__,
            self.default_model,
            self.default_max_tokens,
        )

    # ------------------------------------------------------------------
    # Abstract interface — every subclass must implement these
    # ------------------------------------------------------------------

    @abstractmethod
    def chat(
        self,
        messages: list[ChatMessage],
        *,
        model: str | None = None,
        max_tokens: int | None = None,
        system: str | None = None,
        temperature: float | None = None,
        **kwargs,
    ) -> AIResponse:
        """
        Send a list of messages and return the model's full response.

        Args:
            messages:    Conversation history as a list of ChatMessage objects.
            model:       Override the service's default model for this call.
            max_tokens:  Override the service's default max_tokens for this call.
            system:      System prompt text (provider handles placement).
            temperature: Sampling temperature (0.0 = deterministic, 1.0 = creative).
            **kwargs:    Provider-specific parameters passed through to the SDK.

        Returns:
            AIResponse containing the reply text, model name, usage stats, etc.

        Raises:
            AIServiceError:         Base error — catch this to handle all provider errors.
            AIAuthenticationError:  Invalid or missing API key.
            AIRateLimitError:       Provider rate limit or quota exceeded.
            AITimeoutError:         Request exceeded the configured timeout.
        """

    @abstractmethod
    def stream(
        self,
        messages: list[ChatMessage],
        *,
        model: str | None = None,
        max_tokens: int | None = None,
        system: str | None = None,
        temperature: float | None = None,
        **kwargs,
    ) -> Generator[str, None, None]:
        """
        Stream the model's reply token-by-token as a generator of text chunks.

        Designed for Server-Sent Events (SSE) endpoints: yield each chunk
        directly to the client without buffering the full response.

        Args:
            messages:    Conversation history as a list of ChatMessage objects.
            model:       Override the service's default model for this call.
            max_tokens:  Override the service's default max_tokens for this call.
            system:      System prompt text.
            temperature: Sampling temperature.
            **kwargs:    Provider-specific parameters.

        Yields:
            str — successive text fragments as they arrive from the provider.

        Raises:
            AIServiceError and its subclasses (same as chat()).
        """

    @abstractmethod
    def count_tokens(
        self, messages: list[ChatMessage], system: str | None = None
    ) -> int:
        """
        Estimate the number of tokens the given messages would consume.

        Useful for staying within context-window limits before making an API
        call. Provider SDKs that expose a native counting endpoint should use
        it; others may fall back to a heuristic (e.g. tiktoken).

        Args:
            messages: Conversation history to measure.
            system:   System prompt to include in the count, if any.

        Returns:
            Estimated integer token count.
        """

    # ------------------------------------------------------------------
    # Optional hooks — subclasses may override
    # ------------------------------------------------------------------

    def health_check(self) -> bool:
        """
        Verify connectivity to the provider's API.

        Default implementation sends a minimal chat request and returns True
        on success. Override for a lighter-weight check (e.g. a ping endpoint).

        Returns:
            True if the service is reachable and responding, False otherwise.
        """
        try:
            self.chat(
                [ChatMessage(role=Role.USER, content="ping")],
                max_tokens=1,
            )
            return True
        except AIServiceError as exc:
            self._logger.warning("Health check failed: %s", exc)
            return False

    def close(self) -> None:
        """
        Release any resources held by the service (e.g. HTTP connection pools).

        Called automatically when used as a context manager. No-op by default.
        """

    # ------------------------------------------------------------------
    # Context manager support
    # ------------------------------------------------------------------

    def __enter__(self) -> "BaseAIService":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _resolve_model(self, model: str | None) -> str:
        """Return the provided model string or fall back to the service default."""
        return model or self.default_model

    def _resolve_max_tokens(self, max_tokens: int | None) -> int:
        """Return the provided max_tokens or fall back to the service default."""
        return max_tokens if max_tokens is not None else self.default_max_tokens


# ---------------------------------------------------------------------------
# Exception hierarchy
# ---------------------------------------------------------------------------


class AIServiceError(Exception):
    """
    Base exception for all AI service errors.

    Attributes:
        message:  Human-readable error description.
        provider: Name of the provider that raised the error.
        status_code: HTTP status code returned by the provider (if applicable).
    """

    def __init__(
        self,
        message: str,
        provider: str = "unknown",
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.provider = provider
        self.status_code = status_code

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"provider={self.provider!r}, "
            f"status_code={self.status_code}, "
            f"message={self.message!r})"
        )


class AIAuthenticationError(AIServiceError):
    """Raised when the provider rejects the API key or credentials."""


class AIRateLimitError(AIServiceError):
    """Raised when the provider returns a rate-limit or quota-exceeded response."""


class AITimeoutError(AIServiceError):
    """Raised when a request to the provider exceeds the configured timeout."""


class AIInvalidRequestError(AIServiceError):
    """Raised when the request payload is rejected by the provider (e.g. bad params)."""
