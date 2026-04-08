"""
ai_services/services/service_manager.py
=========================================
Initialises AI services and probes each for availability,
and routes chat / stream calls to whichever backend is live based priority
when multiple AI services are up.

Design goals:
    - Zero-configuration startup: the manager probes both services and works
      with whatever is available.
    - Transparent fallback: if the preferred provider goes down mid-session
      the manager re-probes and fails over automatically.
    - Uniform interface: callers use ``manager.chat()`` / ``manager.stream()``
      and never interact with a provider directly.
    - Thread-safe status tracking via ``threading.Lock``.

Environment variables (set in config/.env):
    ANTHROPIC_API_KEY=sk-ant-...          # required for Claude
    OLLAMA_BASE_URL=http://localhost:11434 # optional, default shown

Basic usage:
    from api.core.ai_services import ServiceManager

    manager = ServiceManager()
    manager.probe()                        # check which services are up

    response = manager.chat("Hello!")
    print(response.content)

    for chunk in manager.stream("Tell me a joke."):
        print(chunk, end="", flush=True)
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Generator

from .base_service import AIResponse, AIServiceError, ChatMessage, Role
from .claude_service import ClaudeService
from .ollama_service import OllamaService

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------


class Provider(str, Enum):
    """Named provider identifiers, ordered by descending priority."""

    OLLAMA = "ollama"
    CLAUDE = "claude"


@dataclass
class ServiceStatus:
    """
    Snapshot of a provider's availability at the last probe.

    Attributes:
        provider:   Which provider this status describes.
        available:  True if the last health-check succeeded.
        error:      Human-readable reason for unavailability, or None.
        latency_ms: Round-trip time of the last health-check in milliseconds,
                    or None if the check has not been run yet.
    """

    provider: Provider
    available: bool = False
    error: str | None = None
    latency_ms: float | None = None


@dataclass
class ProbeResult:
    """
    Aggregated result of a full availability probe across all providers.

    Attributes:
        statuses:         Mapping of Provider → ServiceStatus.
        active_provider:  The highest-priority available provider, or None.
    """

    statuses: dict[Provider, ServiceStatus] = field(default_factory=dict)
    active_provider: Provider | None = None

    @property
    def any_available(self) -> bool:
        """True if at least one provider is available."""
        return self.active_provider is not None

    def summary(self) -> str:
        """Return a human-readable one-line summary."""
        lines = []
        for provider, status in self.statuses.items():
            state = "UP" if status.available else "DOWN"
            latency = (
                f" ({status.latency_ms:.0f} ms)"
                if status.latency_ms is not None
                else ""
            )
            err = f" — {status.error}" if status.error else ""
            lines.append(f"  {provider.value:<8} {state}{latency}{err}")
        active = self.active_provider.value if self.active_provider else "none"
        lines.append(f"  active   → {active}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------


class ServiceManager:
    """
    Manages ClaudeService and OllamaService instances, probes their
    availability, and routes all AI calls to the highest-priority live backend.

    Args:
        auto_probe (bool):
            If True (default), run a full availability probe in ``__init__``.
            Set to False to defer probing until you call ``probe()`` manually.

    Example:
        >>> manager = ServiceManager(ollama_model="mistral")
        >>> print(manager.probe_result.summary())
        >>> response = manager.chat("What is 2 + 2?")
        >>> print(response.content)
    """

    # Priority list — first entry wins when multiple providers are available
    PRIORITY: list[Provider] = [Provider.OLLAMA, Provider.CLAUDE]

    def __init__(self, auto_probe: bool = True) -> None:
        self._logger = logging.getLogger(
            self.__class__.__module__ + "." + self.__class__.__name__
        )
        self._lock = threading.Lock()

        # Initialise services (does NOT make any network calls yet)
        self._services: dict[Provider, OllamaService | ClaudeService] = {}
        self._init_errors: dict[Provider, str] = {}
        self._active_provider: Provider | None = None
        self.probe_result: ProbeResult = ProbeResult()

        self._setup_ollama()
        self._setup_claude()

        if auto_probe:
            self.probe()

    # ------------------------------------------------------------------
    # Initialisation helpers
    # ------------------------------------------------------------------

    def _setup_ollama(self) -> None:
        """
        Instantiate OllamaService, storing any configuration error for later
        reporting without crashing the manager.
        """
        try:
            self._services[Provider.OLLAMA] = OllamaService()
            self._logger.info("OllamaService instance created.")
        except Exception as exc:
            self._init_errors[Provider.OLLAMA] = str(exc)
            self._logger.warning("Could not create OllamaService: %s", exc)

    def _setup_claude(self) -> None:
        """
        Instantiate ClaudeService, storing any configuration error (e.g.
        missing API key) for later reporting without crashing the manager.
        """
        try:
            self._services[Provider.CLAUDE] = ClaudeService()
            self._logger.info("ClaudeService instance created.")
        except Exception as exc:  # noqa: BLE001
            self._init_errors[Provider.CLAUDE] = str(exc)
            self._logger.warning("Could not create ClaudeService: %s", exc)

    # ------------------------------------------------------------------
    # Probing
    # ------------------------------------------------------------------

    def probe(self) -> ProbeResult:
        """
        Health-check every initialised service and elect the highest-priority
        available provider as the active backend.

        Safe to call repeatedly (e.g. on a background scheduler) — protected
        by an internal lock so concurrent probes are serialised.

        Returns:
            ProbeResult with per-provider ServiceStatus entries and the
            elected active_provider.

        Example:
            >>> result = manager.probe()
            >>> print(result.summary())
              ollama   UP (34 ms)
              claude   UP (312 ms)
              active   → ollama
        """
        import time

        with self._lock:
            statuses: dict[Provider, ServiceStatus] = {}

            for provider in self.PRIORITY:
                # Provider could not be initialised (e.g. missing API key)
                if provider not in self._services:
                    statuses[provider] = ServiceStatus(
                        provider=provider,
                        available=False,
                        error=self._init_errors.get(
                            provider, "Service not initialised"
                        ),
                    )
                    continue

                service = self._services[provider]
                t0 = time.monotonic()
                try:
                    ok = service.health_check()
                    latency_ms = (time.monotonic() - t0) * 1000
                    statuses[provider] = ServiceStatus(
                        provider=provider,
                        available=ok,
                        latency_ms=latency_ms,
                        error=None if ok else "Health check returned False",
                    )
                    self._logger.info(
                        "Probe %s → %s (%.0f ms)",
                        provider.value,
                        "UP" if ok else "DOWN",
                        latency_ms,
                    )
                except Exception as exc:  # noqa: BLE001
                    latency_ms = (time.monotonic() - t0) * 1000
                    statuses[provider] = ServiceStatus(
                        provider=provider,
                        available=False,
                        latency_ms=latency_ms,
                        error=str(exc),
                    )
                    self._logger.warning("Probe %s → DOWN: %s", provider.value, exc)

            # Elect highest-priority available provider
            active = next(
                (
                    p
                    for p in self.PRIORITY
                    if statuses.get(p, ServiceStatus(p)).available
                ),
                None,
            )
            self._active_provider = active

            result = ProbeResult(statuses=statuses, active_provider=active)
            self.probe_result = result

            if active:
                self._logger.info("Active provider → %s", active.value)
            else:
                self._logger.error("No AI providers are available.")

            return result

    # ------------------------------------------------------------------
    # Core routing — chat & stream
    # ------------------------------------------------------------------

    def chat(
        self,
        prompt: str | list[ChatMessage],
        *,
        system: str | None = None,
        model: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
        force_provider: Provider | None = None,
        retry_on_failure: bool = True,
        **kwargs,
    ) -> AIResponse:
        """
        Send a chat request to the highest-priority available provider and
        return the model's full response.

        If the elected provider fails mid-call the manager re-probes and
        automatically retries with the next available provider
        (when ``retry_on_failure=True``).

        Args:
            prompt:
                Either a plain string (converted to a single user message) or
                a list of ``ChatMessage`` objects for multi-turn conversations.
            system:
                System prompt override.
            model:
                Model identifier override forwarded to the active service.
            max_tokens:
                Output token limit override.
            temperature:
                Sampling temperature (0.0–1.0).
            force_provider:
                Skip priority logic and use this provider directly.
                Useful for testing or explicit routing.
            retry_on_failure:
                If True (default), re-probe and retry once with the next
                available provider when the primary call fails.
            **kwargs:
                Extra keyword arguments forwarded to the service's ``chat()``.

        Returns:
            AIResponse from whichever provider handled the request.

        Raises:
            RuntimeError:   No providers are available after probing.
            AIServiceError: The active provider returned an unrecoverable error
                            and no fallback succeeded.

        Example:
            >>> # Simple string prompt
            >>> response = manager.chat("Explain recursion in one sentence.")
            >>> print(response.content)

            >>> # Multi-turn history
            >>> from services.base_service import ChatMessage, Role
            >>> history = [
            ...     ChatMessage(Role.USER, "My name is Ada."),
            ...     ChatMessage(Role.ASSISTANT, "Nice to meet you, Ada!"),
            ...     ChatMessage(Role.USER, "What is my name?"),
            ... ]
            >>> response = manager.chat(history)
        """
        messages = self._normalise_prompt(prompt)
        call_kwargs = self._build_call_kwargs(
            system, model, max_tokens, temperature, kwargs
        )

        provider = force_provider or self._require_active_provider()
        service = self._require_service(provider)

        try:
            self._logger.debug("chat() via %s", provider.value)
            return service.chat(messages, **call_kwargs)

        except AIServiceError as exc:
            self._logger.warning("chat() failed on %s: %s", provider.value, exc)
            if retry_on_failure and not force_provider:
                return self._fallback_chat(
                    exclude=provider, messages=messages, call_kwargs=call_kwargs
                )
            raise

    def stream(
        self,
        prompt: str | list[ChatMessage],
        *,
        system: str | None = None,
        model: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
        force_provider: Provider | None = None,
        retry_on_failure: bool = True,
        **kwargs,
    ) -> Generator[str, None, None]:
        """
        Stream the model's reply as successive text chunks from the
        highest-priority available provider.

        Designed for Server-Sent Events endpoints — each yielded string
        fragment should be forwarded to the client immediately.

        Args:
            prompt:           Plain string or list of ChatMessage objects.
            system:           System prompt override.
            model:            Model override.
            max_tokens:       Token limit override.
            temperature:      Sampling temperature.
            force_provider:   Skip priority logic and use a specific provider.
            retry_on_failure: Re-probe and retry with the next provider on
                              failure (default True).
            **kwargs:         Forwarded to the service's ``stream()``.

        Yields:
            str — text fragments as they arrive.

        Raises:
            RuntimeError:   No providers available.
            AIServiceError: Unrecoverable provider error with no fallback.

        Example:
            >>> for chunk in manager.stream("Write a haiku about Python."):
            ...     print(chunk, end="", flush=True)
        """
        messages = self._normalise_prompt(prompt)
        call_kwargs = self._build_call_kwargs(
            system, model, max_tokens, temperature, kwargs
        )

        provider = force_provider or self._require_active_provider()
        service = self._require_service(provider)

        try:
            self._logger.debug("stream() via %s", provider.value)
            yield from service.stream(messages, **call_kwargs)

        except AIServiceError as exc:
            self._logger.warning("stream() failed on %s: %s", provider.value, exc)
            if retry_on_failure and not force_provider:
                yield from self._fallback_stream(
                    exclude=provider, messages=messages, call_kwargs=call_kwargs
                )
            else:
                raise

    # ------------------------------------------------------------------
    # Convenience accessors
    # ------------------------------------------------------------------

    @property
    def active_provider(self) -> Provider | None:
        """The currently elected provider, or None if none are available."""
        return self._active_provider

    @property
    def is_available(self) -> bool:
        """True if at least one provider is currently available."""
        return self._active_provider is not None

    def status(self) -> str:
        """
        Return a formatted multi-line status string from the last probe.

        Example output:
            ollama   UP (34 ms)
            claude   UP (312 ms)
            active   → ollama
        """
        return self.probe_result.summary()

    def get_service(self, provider: Provider) -> OllamaService | ClaudeService:
        """
        Return the raw service instance for a given provider.

        Useful when you need provider-specific methods (e.g.
        ``OllamaService.list_models()``).

        Args:
            provider: The provider whose service instance to retrieve.

        Returns:
            The service instance.

        Raises:
            KeyError: If the provider was not successfully initialised.
        """
        if provider not in self._services:
            raise KeyError(
                f"Provider {provider.value!r} is not initialised. "
                f"Init error: {self._init_errors.get(provider, 'unknown')}"
            )
        return self._services[provider]

    # ------------------------------------------------------------------
    # Fallback helpers
    # ------------------------------------------------------------------

    def _fallback_chat(
        self,
        exclude: Provider,
        messages: list[ChatMessage],
        call_kwargs: dict,
    ) -> AIResponse:
        """
        Re-probe and attempt chat() on the next available provider,
        skipping ``exclude``.

        Args:
            exclude:     The provider that just failed.
            messages:    Original message list.
            call_kwargs: Original call keyword arguments.

        Returns:
            AIResponse from the fallback provider.

        Raises:
            RuntimeError:   No fallback providers are available.
            AIServiceError: The fallback call also failed.
        """
        self._logger.info("Falling back from %s — re-probing…", exclude.value)
        self.probe()

        fallback = next(
            (
                p
                for p in self.PRIORITY
                if p != exclude
                and self.probe_result.statuses.get(p, ServiceStatus(p)).available
            ),
            None,
        )
        if fallback is None:
            raise RuntimeError(
                f"No fallback provider available after {exclude.value} failed."
            )

        self._logger.info("Fallback chat() via %s", fallback.value)
        return self._services[fallback].chat(messages, **call_kwargs)

    def _fallback_stream(
        self,
        exclude: Provider,
        messages: list[ChatMessage],
        call_kwargs: dict,
    ) -> Generator[str, None, None]:
        """
        Re-probe and yield from stream() on the next available provider,
        skipping ``exclude``.

        Args:
            exclude:     The provider that just failed.
            messages:    Original message list.
            call_kwargs: Original call keyword arguments.

        Yields:
            str — text chunks from the fallback provider.

        Raises:
            RuntimeError:   No fallback providers are available.
            AIServiceError: The fallback stream also failed.
        """
        self._logger.info("Falling back from %s — re-probing…", exclude.value)
        self.probe()

        fallback = next(
            (
                p
                for p in self.PRIORITY
                if p != exclude
                and self.probe_result.statuses.get(p, ServiceStatus(p)).available
            ),
            None,
        )
        if fallback is None:
            raise RuntimeError(
                f"No fallback provider available after {exclude.value} failed."
            )

        self._logger.info("Fallback stream() via %s", fallback.value)
        yield from self._services[fallback].stream(messages, **call_kwargs)

    # ------------------------------------------------------------------
    # Internal utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _normalise_prompt(prompt: str | list[ChatMessage]) -> list[ChatMessage]:
        """
        Accept either a plain string or an existing ChatMessage list and always
        return a list of ChatMessage objects.

        A plain string is wrapped in a single ``Role.USER`` message.

        Args:
            prompt: Raw prompt input from the caller.

        Returns:
            List of ChatMessage objects.

        Raises:
            TypeError: If prompt is neither a str nor a list of ChatMessage.
        """
        if isinstance(prompt, str):
            return [ChatMessage(role=Role.USER, content=prompt)]
        if isinstance(prompt, list):
            if not all(isinstance(m, ChatMessage) for m in prompt):
                raise TypeError(
                    "All items in the messages list must be ChatMessage instances."
                )
            return prompt
        raise TypeError(
            f"prompt must be a str or list[ChatMessage], got {type(prompt).__name__}."
        )

    def _build_call_kwargs(
        self,
        system: str | None,
        model: str | None,
        max_tokens: int | None,
        temperature: float | None,
        extra: dict,
    ) -> dict:
        """
        Assemble the keyword arguments to pass to a service's chat() / stream().
        Only includes keys with non-None values to avoid overriding service
        defaults unnecessarily.

        Args:
            system:      System prompt override.
            model:       Model identifier override.
            max_tokens:  Token limit override.
            temperature: Sampling temperature.
            extra:       Any additional kwargs from the caller.

        Returns:
            Dict of keyword arguments ready to unpack into a service call.
        """
        kwargs: dict = {**extra}
        if system is not None:
            kwargs["system"] = system
        if model is not None:
            kwargs["model"] = model
        if max_tokens is not None:
            kwargs["max_tokens"] = max_tokens
        if temperature is not None:
            kwargs["temperature"] = temperature
        return kwargs

    def _require_active_provider(self) -> Provider:
        """
        Return the current active provider, raising RuntimeError if none is
        available. Triggers an automatic re-probe if no provider has been
        elected yet (e.g. ``auto_probe=False`` was used at construction).

        Returns:
            The active Provider enum value.

        Raises:
            RuntimeError: No providers are reachable.
        """
        if self._active_provider is None:
            self._logger.warning("No active provider — probing now.")
            self.probe()
        if self._active_provider is None:
            raise RuntimeError(
                "No AI providers are available. "
                "Start Ollama (ollama serve) or set ANTHROPIC_API_KEY."
            )
        return self._active_provider

    def _require_service(self, provider: Provider) -> OllamaService | ClaudeService:
        """
        Return the service instance for a provider, raising RuntimeError if
        it was never successfully initialised.

        Args:
            provider: The provider to look up.

        Returns:
            The OllamaService or ClaudeService instance.

        Raises:
            RuntimeError: Service was not initialised (e.g. missing config).
        """
        if provider not in self._services:
            raise RuntimeError(
                f"Provider {provider.value!r} is elected as active but its "
                f"service is not initialised: "
                f"{self._init_errors.get(provider, 'unknown error')}"
            )
        return self._services[provider]

    # ------------------------------------------------------------------
    # Context manager support
    # ------------------------------------------------------------------

    def __enter__(self) -> "ServiceManager":
        return self

    def __exit__(self, *_) -> None:
        for service in self._services.values():
            try:
                service.close()
            except Exception:  # noqa: BLE001
                pass
        self._logger.debug("ServiceManager closed all services.")

    def __repr__(self) -> str:
        active = self._active_provider.value if self._active_provider else "none"
        providers = ", ".join(p.value for p in self._services)
        return f"ServiceManager(active={active!r}, providers=[{providers}])"
