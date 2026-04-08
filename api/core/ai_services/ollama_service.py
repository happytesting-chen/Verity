"""
ai_services/services/ollama_service.py
========================================
Ollama implementation of BaseAIService for locally hosted LLMs.

Communicates with a running Ollama server via its REST API (no third-party
SDK required — only the standard-library ``urllib`` and ``json`` modules plus
the ``requests`` package for convenience). All responses are mapped to the
provider-agnostic AIResponse / TokenUsage objects defined in base_service.py.

Supported features:
    - Single-turn and multi-turn chat completions  (/api/chat)
    - Streaming token-by-token responses           (/api/chat with stream=True)
    - Token counting via a generate-prefill trick  (/api/generate with max_tokens=0)
    - Model listing                                (/api/tags)
    - Health check                                 (/api/tags reachability)
    - Pull a model on demand                       (/api/pull)

Installation:
    1. Install Ollama: https://ollama.com/download
    2. Pull a model:   ollama pull llama3
    3. pip install requests

Environment variable (optional, set in config/.env):
    OLLAMA_BASE_URL=http://localhost:11434   # default if unset

Basic usage:
    from services.ollama_service import OllamaService
    from services.base_service import ChatMessage, Role

    service = OllamaService(default_model="llama3")
    response = service.chat([ChatMessage(Role.USER, "Hello!")])
    print(response.content)
"""

from __future__ import annotations

import json
import logging
import os
from typing import Generator

import requests
from requests.exceptions import ConnectionError, ReadTimeout, RequestException

from api.config import settings
from api.constants import DEFAULT_SYSTEM_PROMPT

from .base_service import (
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

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

DEFAULT_BASE_URL = settings.OLLAMA_BASE_URL
DEFAULT_MODEL = settings.OLLAMA_DEFAULT_MODEL
DEFAULT_MAX_TOKENS = settings.OLLAMA_DEFAULT_MAX_TOKENS


# ---------------------------------------------------------------------------
# Service implementation
# ---------------------------------------------------------------------------


class OllamaService(BaseAIService):
    """
    Ollama implementation of BaseAIService for locally hosted LLMs.

    Communicates with the Ollama REST API running on the local machine (or any
    reachable host). No API key is required — Ollama runs entirely offline.

    The service uses ``requests.Session`` for connection pooling so that
    repeated calls reuse the same TCP connection, which meaningfully reduces
    latency when making many sequential requests to a local server.

    Args:
        base_url (str | None):
            Base URL of the Ollama server.
            Defaults to the OLLAMA_BASE_URL env var, or ``http://localhost:11434``.
        default_model (str):
            Model tag to use when none is passed to chat() / stream().
            Must be a model you have already pulled (``ollama pull <model>``).
            Defaults to ``"llama3"``.
        default_max_tokens (int):
            Maximum tokens in the reply when none is passed explicitly.
            Maps to Ollama's ``num_predict`` option. Defaults to 1024.
        default_system (str):
            System prompt used when none is passed explicitly.
            Defaults to ``"You are a helpful assistant."``.
        timeout (int):
            Per-request timeout in seconds. Defaults to 120 — local inference
            can be slow depending on hardware and model size.
        keep_alive (str):
            How long Ollama should keep the model loaded in memory between
            requests. Uses Ollama duration syntax, e.g. ``"5m"``, ``"1h"``,
            ``"0"`` (unload immediately), ``"-1"`` (keep forever).
            Defaults to ``"5m"``.

    Raises:
        ValueError: If ``default_model`` is an empty string.

    Example:
        >>> service = OllamaService(default_model="mistral")
        >>> resp = service.chat([ChatMessage(Role.USER, "What is 2 + 2?")])
        >>> print(resp.content)
        '4'

    Context manager usage:
        >>> with OllamaService() as svc:
        ...     print(svc.chat([ChatMessage(Role.USER, "ping")]).content)
    """

    PROVIDER_NAME = "ollama"

    def __init__(
        self,
        base_url: str | None = None,
        default_model: str = DEFAULT_MODEL,
        default_max_tokens: int = DEFAULT_MAX_TOKENS,
        default_system: str = DEFAULT_SYSTEM_PROMPT,
        timeout: int = 120,
        keep_alive: str = "5m",
    ) -> None:
        if not default_model:
            raise ValueError("default_model must not be empty.")

        super().__init__(
            default_model=default_model,
            default_max_tokens=default_max_tokens,
            timeout=timeout,
        )

        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.default_system = default_system
        self.keep_alive = keep_alive

        # Persistent session for connection pooling
        self._session = requests.Session()
        self._session.headers.update({"Content-Type": "application/json"})

        self._logger.info(
            "OllamaService initialised (base_url=%s, model=%s, max_tokens=%d)",
            self.base_url,
            self.default_model,
            self.default_max_tokens,
        )

    # ------------------------------------------------------------------
    # Public interface — BaseAIService abstract methods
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
        Send a list of ChatMessage objects to the local Ollama server and
        return the model's complete reply as an AIResponse.

        Ollama's ``/api/chat`` endpoint accepts a ``messages`` list with an
        optional leading system message, which this method inserts automatically
        from the ``system`` parameter.

        Args:
            messages:
                Conversation history. Roles must be ``user`` or ``assistant``.
                System-role messages in the list are moved to the top-level
                system field automatically.
            model:
                Ollama model tag (e.g. ``"llama3"``, ``"mistral:7b"``).
                Overrides ``default_model`` for this call only.
            max_tokens:
                Maximum output tokens (Ollama option ``num_predict``).
                Overrides ``default_max_tokens`` for this call only.
                Pass ``-1`` for unlimited generation.
            system:
                System prompt. Overrides ``default_system`` for this call.
            temperature:
                Sampling temperature passed as Ollama option ``temperature``
                (0.0 = deterministic, 1.0 = creative). Omit to use the
                model's built-in default.
            **kwargs:
                Any additional Ollama model options
                (e.g. ``top_p=0.9``, ``seed=42``).
                Forwarded verbatim inside the ``options`` payload key.

        Returns:
            AIResponse with the assistant's reply text, model name, and
            estimated token usage (``prompt_eval_count`` / ``eval_count``
            from Ollama's response).

        Raises:
            AIServiceError:        Base error — connection refused, bad JSON, etc.
            AITimeoutError:        Request exceeded ``self.timeout`` seconds.
            AIInvalidRequestError: Model not found on the local Ollama server.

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
        payload = self._build_chat_payload(
            messages=messages,
            model=model,
            max_tokens=max_tokens,
            system=system,
            temperature=temperature,
            stream=False,
            extra_options=kwargs,
        )

        self._logger.debug(
            "chat() → model=%s, messages=%d",
            payload["model"],
            len(payload["messages"]),
        )

        raw = self._post(endpoint="/api/chat", payload=payload, stream=False)
        return self._build_response(raw, model_override=payload["model"])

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
        Stream the Ollama model's reply as successive text chunks.

        Uses Ollama's ``/api/chat`` endpoint with ``stream: true``. Each
        newline-delimited JSON object from the server yields its ``message.content``
        fragment immediately, enabling real-time Server-Sent Events delivery.

        Args:
            messages:    Conversation history (same rules as ``chat()``).
            model:       Override ``default_model`` for this call.
            max_tokens:  Override ``default_max_tokens`` for this call.
            system:      System prompt override.
            temperature: Sampling temperature.
            **kwargs:    Additional Ollama model options.

        Yields:
            str — successive text fragments as they arrive from Ollama.

        Raises:
            Same exceptions as ``chat()``.

        Example:
            >>> for chunk in service.stream([ChatMessage(Role.USER, "Count to 5.")]):
            ...     print(chunk, end="", flush=True)
        """
        payload = self._build_chat_payload(
            messages=messages,
            model=model,
            max_tokens=max_tokens,
            system=system,
            temperature=temperature,
            stream=True,
            extra_options=kwargs,
        )

        self._logger.debug(
            "stream() → model=%s, messages=%d",
            payload["model"],
            len(payload["messages"]),
        )

        try:
            with self._session.post(
                url=f"{self.base_url}/api/chat",
                json=payload,
                stream=True,
                timeout=self.timeout,
            ) as resp:
                self._raise_for_status(resp)

                for raw_line in resp.iter_lines():
                    if not raw_line:
                        continue
                    try:
                        chunk = json.loads(raw_line)
                    except json.JSONDecodeError as exc:
                        raise AIServiceError(
                            f"Invalid JSON in stream: {raw_line!r}",
                            provider=self.PROVIDER_NAME,
                        ) from exc

                    content = chunk.get("message", {}).get("content", "")
                    if content:
                        yield content

                    if chunk.get("done"):
                        break

        except ReadTimeout as exc:
            raise AITimeoutError(
                f"Ollama streaming request timed out after {self.timeout}s.",
                provider=self.PROVIDER_NAME,
            ) from exc
        except ConnectionError as exc:
            raise AIServiceError(
                f"Cannot reach Ollama server at {self.base_url}. "
                "Is Ollama running? Try: ollama serve",
                provider=self.PROVIDER_NAME,
            ) from exc
        except RequestException as exc:
            raise AIServiceError(str(exc), provider=self.PROVIDER_NAME) from exc

    def count_tokens(
        self,
        messages: list[ChatMessage],
        system: str | None = None,
    ) -> int:
        """
        Estimate the prompt token count by sending the conversation to Ollama
        with ``num_predict=0`` (generate nothing, just count the prompt).

        Uses the ``/api/generate`` endpoint with the messages serialised into
        a single prompt string, which Ollama evaluates without producing output.
        The returned ``prompt_eval_count`` is the token count.

        Note:
            This does consume a small amount of GPU/CPU time for the prompt
            evaluation phase. It is accurate for the model's tokeniser but
            slightly slower than a pure heuristic.

        Args:
            messages: Conversation history to measure.
            system:   Optional system prompt to prepend.

        Returns:
            Integer token count as reported by Ollama.

        Raises:
            AIServiceError and its subclasses (same as ``chat()``).

        Example:
            >>> n = service.count_tokens([ChatMessage(Role.USER, "Hello!")])
            >>> print(n)
            6
        """
        resolved_system = system or self.default_system
        prompt_parts: list[str] = []

        if resolved_system:
            prompt_parts.append(f"[SYSTEM] {resolved_system}")

        for msg in messages:
            prefix = "[USER]" if msg.role == Role.USER else "[ASSISTANT]"
            prompt_parts.append(f"{prefix} {msg.content}")

        prompt = "\n".join(prompt_parts)

        payload = {
            "model": self.default_model,
            "prompt": prompt,
            "stream": False,
            "options": {"num_predict": 0},
            "keep_alive": self.keep_alive,
        }

        raw = self._post(endpoint="/api/generate", payload=payload, stream=False)
        return raw.get("prompt_eval_count", 0)

    # ------------------------------------------------------------------
    # Extra Ollama-specific public methods
    # ------------------------------------------------------------------

    def list_models(self) -> list[dict]:
        """
        Return all models currently available on the local Ollama server.

        Calls ``GET /api/tags``. The returned list contains dicts with at
        minimum a ``"name"`` key (e.g. ``"llama3:latest"``).

        Returns:
            List of model info dicts as returned by Ollama.

        Raises:
            AIServiceError: If the server is unreachable or returns an error.

        Example:
            >>> models = service.list_models()
            >>> [m["name"] for m in models]
            ['llama3:latest', 'mistral:7b']
        """
        try:
            resp = self._session.get(
                url=f"{self.base_url}/api/tags",
                timeout=self.timeout,
            )
            self._raise_for_status(resp)
            return resp.json().get("models", [])
        except (ConnectionError, ReadTimeout, RequestException) as exc:
            raise AIServiceError(
                f"Failed to list models: {exc}",
                provider=self.PROVIDER_NAME,
            ) from exc

    def pull_model(self, model_name: str) -> None:
        """
        Pull (download) a model from the Ollama model registry.

        Streams progress lines from ``/api/pull`` and logs them at DEBUG
        level. Blocks until the pull is complete or an error occurs.

        Args:
            model_name: The model tag to pull, e.g. ``"llama3"`` or
                        ``"mistral:7b"``.

        Raises:
            AIServiceError: If the pull fails or the server is unreachable.

        Example:
            >>> service.pull_model("phi3")
            # Logs progress; blocks until complete.
        """
        self._logger.info("Pulling model '%s' from Ollama registry…", model_name)
        payload = {"name": model_name, "stream": True}

        try:
            with self._session.post(
                url=f"{self.base_url}/api/pull",
                json=payload,
                stream=True,
                timeout=None,  # Pull duration is unbounded
            ) as resp:
                self._raise_for_status(resp)
                for raw_line in resp.iter_lines():
                    if raw_line:
                        try:
                            event = json.loads(raw_line)
                            self._logger.debug("pull: %s", event.get("status", ""))
                        except json.JSONDecodeError:
                            pass
        except (ConnectionError, ReadTimeout, RequestException) as exc:
            raise AIServiceError(
                f"Failed to pull model '{model_name}': {exc}",
                provider=self.PROVIDER_NAME,
            ) from exc

        self._logger.info("Model '%s' pulled successfully.", model_name)

    def health_check(self) -> bool:
        """
        Verify that the Ollama server is reachable by calling ``GET /api/tags``.

        Returns:
            True if the server responds with HTTP 200, False otherwise.
        """
        try:
            resp = self._session.get(
                url=f"{self.base_url}/api/tags",
                timeout=5,
            )
            return resp.status_code == 200
        except (ConnectionError, ReadTimeout, RequestException) as exc:
            self._logger.warning("Ollama health check failed: %s", exc)
            return False

    def close(self) -> None:
        """
        Close the underlying ``requests.Session`` and release socket resources.
        Called automatically when used as a context manager.
        """
        self._session.close()
        self._logger.debug("OllamaService closed.")

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _build_chat_payload(
        self,
        messages: list[ChatMessage],
        model: str | None,
        max_tokens: int | None,
        system: str | None,
        temperature: float | None,
        stream: bool,
        extra_options: dict,
    ) -> dict:
        """
        Construct the JSON payload for ``/api/chat``.

        Ollama expects the system prompt as an initial message with
        ``role: "system"`` inside the ``messages`` array (unlike Anthropic,
        which uses a top-level ``system`` parameter). This helper prepends
        the system message automatically.

        Args:
            messages:      Conversation history (ChatMessage list).
            model:         Model override (or None to use default).
            max_tokens:    Token limit override (or None to use default).
            system:        System prompt override (or None to use default).
            temperature:   Sampling temperature (or None to omit).
            stream:        Whether to request a streaming response.
            extra_options: Additional Ollama model options from **kwargs.

        Returns:
            dict ready to be JSON-serialised and sent to Ollama.
        """
        resolved_model = self._resolve_model(model)
        resolved_max_tokens = self._resolve_max_tokens(max_tokens)
        resolved_system = system or self.default_system

        # Build message list: system first, then conversation
        api_messages: list[dict] = []
        if resolved_system:
            api_messages.append({"role": "system", "content": resolved_system})

        # Append user/assistant turns, skipping any system messages in the list
        # (callers should use the system= parameter instead)
        for msg in messages:
            if msg.role != Role.SYSTEM:
                api_messages.append(msg.to_dict())

        # Ollama model options
        options: dict = {"num_predict": resolved_max_tokens, **extra_options}
        if temperature is not None:
            options["temperature"] = temperature

        return {
            "model": resolved_model,
            "messages": api_messages,
            "stream": stream,
            "options": options,
            "keep_alive": self.keep_alive,
        }

    def _post(self, endpoint: str, payload: dict, stream: bool) -> dict:
        """
        Send a non-streaming POST request to the Ollama server and return the
        parsed JSON response body.

        Args:
            endpoint: Path relative to ``self.base_url`` (e.g. ``"/api/chat"``).
            payload:  Request body to JSON-serialise.
            stream:   Whether to request streaming (must be ``False`` here —
                      streaming is handled separately in ``stream()``).

        Returns:
            Parsed JSON response as a dict.

        Raises:
            AITimeoutError:        Request timed out.
            AIServiceError:        Connection refused or any other HTTP error.
        """
        try:
            resp = self._session.post(
                url=f"{self.base_url}{endpoint}",
                json=payload,
                timeout=self.timeout,
            )
            self._raise_for_status(resp)
            return resp.json()

        except ReadTimeout as exc:
            raise AITimeoutError(
                f"Ollama request to {endpoint} timed out after {self.timeout}s.",
                provider=self.PROVIDER_NAME,
            ) from exc
        except ConnectionError as exc:
            raise AIServiceError(
                f"Cannot reach Ollama server at {self.base_url}. "
                "Is Ollama running? Try: ollama serve",
                provider=self.PROVIDER_NAME,
            ) from exc
        except RequestException as exc:
            raise AIServiceError(str(exc), provider=self.PROVIDER_NAME) from exc

    def _raise_for_status(self, resp: requests.Response) -> None:
        """
        Inspect an HTTP response and raise the appropriate AIServiceError
        subclass if the status code indicates a failure.

        Ollama does not require authentication, so 401/403 would indicate a
        reverse-proxy misconfiguration rather than a missing API key.

        Args:
            resp: The ``requests.Response`` object to inspect.

        Raises:
            AIAuthenticationError:  HTTP 401 / 403.
            AIRateLimitError:       HTTP 429.
            AIInvalidRequestError:  HTTP 400 / 404 (model not found, bad param).
            AIServiceError:         Any other non-2xx status code.
        """
        if resp.ok:
            return

        # Attempt to extract Ollama's error message from the response body
        try:
            body = resp.json()
            server_message = body.get("error", resp.text)
        except ValueError:
            server_message = resp.text

        status = resp.status_code

        if status in (401, 403):
            raise AIAuthenticationError(
                f"Ollama server rejected the request ({status}): {server_message}",
                provider=self.PROVIDER_NAME,
                status_code=status,
            )
        if status == 429:
            raise AIRateLimitError(
                f"Ollama server is overloaded ({status}): {server_message}",
                provider=self.PROVIDER_NAME,
                status_code=status,
            )
        if status in (400, 404):
            raise AIInvalidRequestError(
                f"Ollama bad request ({status}): {server_message}. "
                "Check the model name with: ollama list",
                provider=self.PROVIDER_NAME,
                status_code=status,
            )

        raise AIServiceError(
            f"Ollama server error ({status}): {server_message}",
            provider=self.PROVIDER_NAME,
            status_code=status,
        )

    def _build_response(self, raw: dict, model_override: str) -> AIResponse:
        """
        Map a raw Ollama ``/api/chat`` response dict to a provider-agnostic
        AIResponse object.

        Ollama reports token counts in ``prompt_eval_count`` (input) and
        ``eval_count`` (output). The ``done_reason`` field mirrors the
        ``stop_reason`` concept from other providers.

        Args:
            raw:            Parsed JSON dict from Ollama's /api/chat endpoint.
            model_override: The model string that was sent in the request
                            (Ollama echoes it back in ``raw["model"]``).

        Returns:
            Populated AIResponse.
        """
        content = raw.get("message", {}).get("content", "")
        model_name = raw.get("model", model_override)

        usage = TokenUsage(
            input_tokens=raw.get("prompt_eval_count", 0),
            output_tokens=raw.get("eval_count", 0),
        )

        return AIResponse(
            content=content,
            model=model_name,
            provider=self.PROVIDER_NAME,
            usage=usage,
            stop_reason=raw.get("done_reason"),
            raw=raw,
        )
