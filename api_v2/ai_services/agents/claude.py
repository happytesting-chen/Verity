"""
ai_services/services/claude_service.py
========================================
Anthropic Claude implementation of BaseAIService.

Wraps the official `anthropic` Python SDK and maps its responses to the
provider-agnostic AIResponse / TokenUsage objects defined in base_service.py.

Supported features:
    - Single-turn and multi-turn chat completions
    - Streaming (token-by-token via SSE)
    - Native token counting via the Anthropic count_tokens API
    - Automatic retry on transient errors (via the SDK's built-in retry logic)

Installation:
    pip install anthropic==0.89.0

Environment variable (set in api/config/.env):
    ANTHROPIC_API_KEY=sk-ant-...

Basic usage:
    from services.claude_service import ClaudeService
    from services.base_service import ChatMessage, Role

    service = ClaudeService()
    response = service.chat([ChatMessage(Role.USER, "Hello!")])
    print(response.content)
"""

from __future__ import annotations

import logging
from typing import Generator

import anthropic

from ..base import (
    AIAuthenticationError,
    AIInvalidRequestError,
    AIRateLimitError,
    AIResponse,
    AIServiceError,
    AITimeoutError,
    BaseAIService,
    ChatMessage,
    Role,
    TokenUsage,
)

from settings import settings
from prompts import DEFAULT_SYSTEM_PROMPT

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Default constants
# ---------------------------------------------------------------------------

DEFAULT_MODEL = settings.ANTHROPIC_DEFAULT_MODEL
DEFAULT_MAX_TOKENS = settings.ANTHROPIC_DEFAULT_MAX_TOKENS


# ---------------------------------------------------------------------------
# Service implementation
# ---------------------------------------------------------------------------


class ClaudeService(BaseAIService):
    """
    Anthropic Claude implementation of BaseAIService.

    Instantiate once at application startup and reuse across requests —
    the underlying `anthropic.Anthropic` client manages its own connection
    pool and is thread-safe.

    Args:
        api_key (str | None):
            Anthropic API key. Defaults to the ANTHROPIC_API_KEY environment
            variable. Raises ValueError if neither is provided.
        default_model (str):
            Model identifier used when no model is passed to chat() / stream().
            Defaults to ``claude-sonnet-4-20250514``.
        default_max_tokens (int):
            Output token limit used when no max_tokens is passed.
            Defaults to 1024.
        default_system (str):
            System prompt used when no system is passed.
            Defaults to "You are a helpful assistant."
        max_retries (int):
            Number of automatic retries on transient errors (5xx, timeouts).
            Passed directly to the Anthropic SDK. Defaults to 2.
        timeout (int):
            Per-request timeout in seconds. Defaults to 30.

    Raises:
        ValueError: If no API key is available.

    Example:
        >>> service = ClaudeService(default_model="claude-haiku-4-6")
        >>> resp = service.chat([ChatMessage(Role.USER, "What is 2 + 2?")])
        >>> print(resp.content)
        '4'
    """

    PROVIDER_NAME = "anthropic"

    def __init__(
        self,
        api_key: str | None = None,
        default_model: str = DEFAULT_MODEL,
        default_max_tokens: int = DEFAULT_MAX_TOKENS,
        default_system: str = DEFAULT_SYSTEM_PROMPT,
        max_retries: int = 2,
        timeout: int = 30,
    ) -> None:
        super().__init__(
            default_model=default_model,
            default_max_tokens=default_max_tokens,
            timeout=timeout,
        )

        resolved_key = api_key or settings.ANTHROPIC_API_KEY
        if not resolved_key:
            raise ValueError(
                "No Anthropic API key found. "
                "Pass api_key= or set the ANTHROPIC_API_KEY environment variable."
            )

        self.default_system = default_system

        self._client = anthropic.Anthropic(
            api_key=resolved_key,
            max_retries=max_retries,
            timeout=timeout,
        )

        self._logger.info(
            "ClaudeService initialised (model=%s, max_tokens=%d)",
            self.default_model,
            self.default_max_tokens,
        )

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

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
        Send a list of ChatMessage objects to Claude and return the full reply.

        Args:
            messages:    Conversation history. Must contain at least one message
                         with role ``user``. System messages are ignored here —
                         use the ``system`` parameter instead.
            model:       Claude model identifier. Overrides ``default_model``.
            max_tokens:  Maximum tokens in the reply. Overrides ``default_max_tokens``.
            system:      System prompt. Overrides ``default_system``.
            temperature: Sampling temperature (0.0–1.0). Omit to use the model
                         default.
            **kwargs:    Additional keyword arguments forwarded to
                         ``anthropic.Anthropic.messages.create()``.

        Returns:
            AIResponse with the assistant's reply, model name, and token usage.

        Raises:
            AIAuthenticationError:  Invalid API key.
            AIRateLimitError:       Provider quota exceeded.
            AITimeoutError:         Request timed out.
            AIInvalidRequestError:  Bad request (e.g. empty messages list).
            AIServiceError:         Any other provider error.

        Example:
            >>> history = [
            ...     ChatMessage(Role.USER, "My name is Ada."),
            ...     ChatMessage(Role.ASSISTANT, "Nice to meet you, Ada!"),
            ...     ChatMessage(Role.USER, "What is my name?"),
            ... ]
            >>> resp = service.chat(history)
            >>> print(resp.content)
            'Your name is Ada.'
        """
        resolved_model = self._resolve_model(model)
        resolved_max_tokens = self._resolve_max_tokens(max_tokens)
        resolved_system = system or self.default_system
        api_messages = self._to_api_messages(messages)

        # Build optional parameters
        create_kwargs: dict = {**kwargs}
        if temperature is not None:
            create_kwargs["temperature"] = temperature

        self._logger.debug(
            "chat() → model=%s, max_tokens=%d, messages=%d",
            resolved_model,
            resolved_max_tokens,
            len(api_messages),
        )

        try:
            with self._client.messages.stream(
                model=resolved_model,
                max_tokens=resolved_max_tokens,
                system=resolved_system,
                messages=api_messages,
                **create_kwargs,
            ) as stream:
                response = stream.get_final_message()
        except anthropic.APIError as exc:
            raise self._map_exception(exc) from exc

        return self._build_response(response)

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
        Stream Claude's reply as successive text chunks.

        Intended for Server-Sent Events endpoints. Yields each text fragment
        as it arrives, so the caller can forward it to the client immediately
        without buffering the entire response.

        Args:
            messages:    Conversation history (same rules as ``chat()``).
            model:       Override ``default_model``.
            max_tokens:  Override ``default_max_tokens``.
            system:      System prompt. Overrides ``default_system``.
            temperature: Sampling temperature.
            **kwargs:    Extra kwargs forwarded to the Anthropic SDK.

        Yields:
            str — each text chunk as it arrives from the API.

        Raises:
            Same exceptions as ``chat()``.

        Example:
            >>> for chunk in service.stream([ChatMessage(Role.USER, "Count to 5.")]):
            ...     print(chunk, end="", flush=True)
        """
        resolved_model = self._resolve_model(model)
        resolved_max_tokens = self._resolve_max_tokens(max_tokens)
        resolved_system = system or self.default_system
        api_messages = self._to_api_messages(messages)

        create_kwargs: dict = {**kwargs}
        if temperature is not None:
            create_kwargs["temperature"] = temperature

        self._logger.debug(
            "stream() → model=%s, max_tokens=%d, messages=%d",
            resolved_model,
            resolved_max_tokens,
            len(api_messages),
        )

        try:
            with self._client.messages.stream(
                model=resolved_model,
                max_tokens=resolved_max_tokens,
                system=resolved_system,
                messages=api_messages,
                **create_kwargs,
            ) as stream:
                for chunk in stream.text_stream:
                    yield chunk
        except anthropic.APIError as exc:
            raise self._map_exception(exc) from exc

    def count_tokens(
        self,
        messages: list[ChatMessage],
        system: str | None = None,
    ) -> int:
        """
        Return the exact token count for a list of messages using Anthropic's
        native token-counting endpoint (does not consume output tokens).

        Args:
            messages: Conversation history to measure.
            system:   Optional system prompt to include in the count.

        Returns:
            Integer token count as reported by the Anthropic API.

        Raises:
            AIServiceError and its subclasses (same as ``chat()``).

        Example:
            >>> n = service.count_tokens([ChatMessage(Role.USER, "Hello!")])
            >>> print(n)
            10
        """
        api_messages = self._to_api_messages(messages)
        count_kwargs: dict = {"messages": api_messages, "model": self.default_model}
        if system or self.default_system:
            count_kwargs["system"] = system or self.default_system

        try:
            result = self._client.messages.count_tokens(**count_kwargs)
            return result.input_tokens
        except anthropic.APIError as exc:
            raise self._map_exception(exc) from exc

    def health_check(self) -> bool:
        """
        Send a minimal request to verify the API key and network are working.

        Returns:
            True if the API responds successfully, False otherwise.
        """
        try:
            self._client.messages.create(
                model=self.default_model,
                max_tokens=1,
                messages=[{"role": "user", "content": "ping"}],
            )
            return True
        except anthropic.APIError as exc:
            self._logger.warning("Health check failed: %s", exc)
            return False

    def close(self) -> None:
        """
        Close the underlying HTTP client and release connection pool resources.
        Called automatically when used as a context manager.
        """
        self._client.close()
        self._logger.debug("ClaudeService closed.")

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_api_messages(messages: list[ChatMessage]) -> list[dict]:
        """
        Convert a list of ChatMessage objects to the dict format expected by
        the Anthropic SDK. System-role messages are filtered out here because
        the Anthropic API receives the system prompt as a top-level parameter,
        not inside the messages list.

        Args:
            messages: Conversation history.

        Returns:
            List of dicts with 'role' and 'content' keys, system messages excluded.
        """
        return [m.to_dict() for m in messages if m.role != Role.SYSTEM]

    def _build_response(self, raw: anthropic.types.ParsedMessage) -> AIResponse:
        """
        Map a raw Anthropic SDK Message object to a provider-agnostic AIResponse.

        Args:
            raw: The Message object returned by ``messages.stream().get_final_message()``.

        Returns:
            AIResponse populated with content, model, usage, and stop_reason.
        """
        content_text = raw.content[0].text if raw.content else ""

        usage = TokenUsage(
            input_tokens=raw.usage.input_tokens,
            output_tokens=raw.usage.output_tokens,
        )

        return AIResponse(
            content=content_text,
            model=raw.model,
            provider=self.PROVIDER_NAME,
            usage=usage,
            stop_reason=raw.stop_reason,
            raw=raw,
        )

    def _map_exception(self, exc: anthropic.APIError) -> AIServiceError:
        """
        Translate an Anthropic SDK exception into the provider-agnostic
        exception hierarchy defined in base_service.py.

        Args:
            exc: The original Anthropic SDK exception.

        Returns:
            An AIServiceError subclass instance with the provider name and
            HTTP status code attached.
        """
        status_code: int | None = getattr(exc, "status_code", None)
        message = str(exc)

        if isinstance(exc, anthropic.AuthenticationError):
            return AIAuthenticationError(
                message, provider=self.PROVIDER_NAME, status_code=status_code
            )

        if isinstance(exc, anthropic.RateLimitError):
            return AIRateLimitError(
                message, provider=self.PROVIDER_NAME, status_code=status_code
            )

        if isinstance(exc, anthropic.APITimeoutError):
            return AITimeoutError(
                message, provider=self.PROVIDER_NAME, status_code=status_code
            )

        if isinstance(exc, anthropic.BadRequestError):
            return AIInvalidRequestError(
                message, provider=self.PROVIDER_NAME, status_code=status_code
            )

        return AIServiceError(
            message, provider=self.PROVIDER_NAME, status_code=status_code
        )
