"""Constrained opt-in HTTP clients for Ollama (127.0.0.1) and OpenAI-compatible HTTPS APIs.

Security invariants (ADR-0010):
- Lives outside cagebounty.ai (preserving AST zero-network isolation) and outside target transport.
- Disabled unless explicitly opted in by the user.
- Never receives target credentials, raw responses, or EvidenceStore handles.
- Ollama client accepts ONLY literal http://127.0.0.1:<port>/api/chat and verifies TCP peer IP.
- OpenAI-compatible client requires strict HTTPS, reads API key strictly from runtime env var
  (never persisted or logged), disables proxies/redirects, and caps response bytes (<= 256 KiB).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from urllib.parse import urlsplit

import httpx

from cagebounty.ai.llm_protocol import CallbackLlmAdvisor

_OLLAMA_ENDPOINT_RE = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})(/api/chat)$")
_ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_MAX_LLM_RESPONSE_BYTES = 256 * 1024
_DEFAULT_TIMEOUT = httpx.Timeout(connect=5.0, read=30.0, write=10.0, pool=5.0)


class LlmClientError(ValueError):
    """Raised when an opt-in LLM client configuration or HTTP call fails safely."""


def _validate_model_name(model: str) -> str:
    cleaned = model.strip()
    if not _MODEL_NAME_RE.fullmatch(cleaned):
        raise LlmClientError(f"Invalid LLM model identifier: {model!r}")
    return cleaned


def _read_bounded_json_response(response: httpx.Response) -> dict[str, object]:
    if response.status_code < 200 or response.status_code >= 300:
        raise LlmClientError(f"LLM endpoint returned HTTP {response.status_code}")
    buf = bytearray()
    for chunk in response.iter_bytes(chunk_size=8192):
        buf.extend(chunk)
        if len(buf) > _MAX_LLM_RESPONSE_BYTES:
            raise LlmClientError(
                f"LLM response exceeded maximum size ({_MAX_LLM_RESPONSE_BYTES} bytes)"
            )
    try:
        parsed = json.loads(buf.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LlmClientError("LLM endpoint returned invalid UTF-8 JSON") from exc
    if not isinstance(parsed, dict):
        raise LlmClientError("LLM endpoint JSON root must be an object")
    return parsed


def build_ollama_advisor(
    *,
    model: str = "llama3.2",
    endpoint: str = "http://127.0.0.1:11434/api/chat",
    timeout: httpx.Timeout = _DEFAULT_TIMEOUT,
) -> CallbackLlmAdvisor:
    """Create a local-only Ollama CallbackLlmAdvisor strictly bound to 127.0.0.1."""
    validated_model = _validate_model_name(model)
    match = _OLLAMA_ENDPOINT_RE.fullmatch(endpoint.strip())
    if match is None:
        raise LlmClientError(
            "Ollama endpoint must be strictly 'http://127.0.0.1:<port>/api/chat' "
            "(no remote hosts, hostnames, or custom paths)"
        )
    expected_port = int(match.group(1))
    if expected_port < 1 or expected_port > 65535:
        raise LlmClientError("Ollama endpoint port must be between 1 and 65535")
    canonical_endpoint = f"http://127.0.0.1:{expected_port}/api/chat"

    def _complete(system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": validated_model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with (
            httpx.Client(
                timeout=timeout,
                follow_redirects=False,
                max_redirects=0,
                trust_env=False,
            ) as client,
            client.stream(
                "POST",
                canonical_endpoint,
                json=payload,
                headers={"Accept": "application/json"},
            ) as response,
        ):
            net_stream = response.extensions.get("network_stream")
            peer = (
                net_stream.get_extra_info("server_addr")
                if net_stream is not None
                else None
            )
            if (
                not isinstance(peer, tuple)
                or len(peer) != 2
                or peer[0] != "127.0.0.1"
                or peer[1] != expected_port
            ):
                raise LlmClientError(
                    f"Ollama peer {peer!r} violated literal 127.0.0.1:{expected_port} boundary"
                )
            data = _read_bounded_json_response(response)
        message = data.get("message")
        if not isinstance(message, dict):
            raise LlmClientError("Ollama response missing 'message' object")
        content = message.get("content")
        if not isinstance(content, str):
            raise LlmClientError("Ollama response missing 'message.content' string")
        return content

    safe_model = re.sub(r"[^A-Za-z0-9._-]", "_", validated_model)
    return CallbackLlmAdvisor(
        provider_name=f"ollama-{safe_model}",
        complete=_complete,
    )


def build_openai_compat_advisor(
    *,
    model: str,
    endpoint: str,
    api_key_env: str = "CAGEBOUNTY_AI_API_KEY",
    env: Mapping[str, str] | None = None,
    timeout: httpx.Timeout = _DEFAULT_TIMEOUT,
) -> CallbackLlmAdvisor:
    """Create an opt-in HTTPS-only OpenAI-compatible CallbackLlmAdvisor."""
    validated_model = _validate_model_name(model)
    if not _ENV_VAR_RE.fullmatch(api_key_env):
        raise LlmClientError(
            "api_key_env must be an environment variable identifier, never a raw API key"
        )
    source = os.environ if env is None else env
    api_key = (source.get(api_key_env) or "").strip()
    if len(api_key) < 4 or any(ord(ch) < 32 or ord(ch) >= 127 for ch in api_key):
        raise LlmClientError(
            f"Missing or invalid runtime API key in environment variable {api_key_env!r}"
        )

    cleaned_url = endpoint.strip()
    parsed = urlsplit(cleaned_url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment != ""
    ):
        raise LlmClientError(
            "OpenAI-compatible endpoint must be a valid HTTPS URL with no userinfo or fragment"
        )

    def _complete(system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": validated_model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with (
            httpx.Client(
                timeout=timeout,
                follow_redirects=False,
                max_redirects=0,
                trust_env=False,
            ) as client,
            client.stream(
                "POST",
                cleaned_url,
                json=payload,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Accept": "application/json",
                },
            ) as response,
        ):
            data = _read_bounded_json_response(response)
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise LlmClientError("OpenAI-compatible response missing 'choices[0]'")
        msg = choices[0].get("message")
        if not isinstance(msg, dict):
            raise LlmClientError("OpenAI-compatible response missing 'choices[0].message'")
        content = msg.get("content")
        if not isinstance(content, str):
            raise LlmClientError("OpenAI-compatible response missing 'choices[0].message.content'")
        return content

    safe_model = re.sub(r"[^A-Za-z0-9._-]", "_", validated_model)
    return CallbackLlmAdvisor(
        provider_name=f"openai-compat-{safe_model}",
        complete=_complete,
    )
