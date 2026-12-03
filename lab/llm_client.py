"""Lightweight LLM client adapters for Ollama and OpenAI-compatible endpoints."""

from __future__ import annotations

import os
from typing import Protocol
import requests


class ChatMessage(dict):
    """Typed dictionary helper for chat messages with 'role' and 'content'."""


class LLMClient(Protocol):
    """Protocol implemented by all LLM backends and test mocks."""

    def chat(self, messages: list[dict[str, str]], temperature: float = 0.2) -> str:
        """Send chat messages and return the assistant text response."""
        ...


class OllamaClient:
    """Client for a local Ollama instance (/api/chat)."""

    def __init__(
        self,
        model: str = "lukey03/qwen3.5-9b-abliterated",
        base_url: str | None = None,
        timeout: int = 120,
    ) -> None:
        self.model = model
        self.base_url = (base_url or os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")).rstrip("/")
        self.timeout = timeout

    def chat(self, messages: list[dict[str, str]], temperature: float = 0.2) -> str:
        resp = requests.post(
            f"{self.base_url}/api/chat",
            json={
                "model": self.model,
                "messages": messages,
                "stream": False,
                "options": {"temperature": temperature},
            },
            timeout=self.timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["message"]["content"]


class OpenAICompatibleClient:
    """Client for any OpenAI-compatible /v1/chat/completions endpoint (Groq, OpenRouter, vLLM, etc.)."""

    def __init__(
        self,
        model: str,
        base_url: str,
        api_key: str | None = None,
        timeout: int = 60,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.getenv("OPENAI_API_KEY", "")
        self.timeout = timeout

    def chat(self, messages: list[dict[str, str]], temperature: float = 0.2) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        resp = requests.post(
            f"{self.base_url}/chat/completions",
            headers=headers,
            json={
                "model": self.model,
                "messages": messages,
                "temperature": temperature,
            },
            timeout=self.timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]
