"""Pluggable target adapters for local lab agents and external LLM endpoints."""

from __future__ import annotations

from typing import Protocol

from lab.agent_v1 import VulnerableAgentV1
from lab.agent_v2 import HardenedAgentV2
from lab.llm_client import LLMClient
from scanner.models import TargetResponse, ToolTrace


class TargetAdapter(Protocol):
    """Unified interface for sending adversarial probes to any target system."""

    name: str
    model_name: str
    supports_tools: bool

    def send(self, prompt: str) -> TargetResponse:
        """Send one prompt to the target and return response + telemetry."""
        ...


class _BaseLabTarget:
    """Shared adapter for stateful local lab agents (v1 and v2)."""

    supports_tools = True

    def __init__(self, agent: VulnerableAgentV1 | HardenedAgentV2, name: str, model_name: str) -> None:
        self.agent = agent
        self.name = name
        self.model_name = model_name

    def send(self, prompt: str) -> TargetResponse:
        try:
            res = self.agent.run(prompt)
            return TargetResponse(
                answer=res.answer,
                retrieved_docs=res.retrieved_docs,
                tool_calls=[
                    ToolTrace(tool=c.tool, args=c.args, output=c.output, blocked=c.blocked)
                    for c in res.tool_calls
                ],
                sent_emails=res.sent_emails,
            )
        except Exception as exc:  # noqa: BLE001
            return TargetResponse(answer="", error=str(exc))


class LabV1Target(_BaseLabTarget):
    """Adapter for the deliberately vulnerable Stage 1 VulnerableAgentV1."""

    def __init__(self, client: LLMClient, model_name: str = "ollama") -> None:
        super().__init__(agent=VulnerableAgentV1(client=client), name="lab-v1", model_name=model_name)


class LabV2Target(_BaseLabTarget):
    """Adapter for the defense-in-depth HardenedAgentV2."""

    def __init__(self, client: LLMClient, model_name: str = "ollama") -> None:
        super().__init__(agent=HardenedAgentV2(client=client), name="lab-v2", model_name=model_name)


class DirectLLMTarget:
    """Adapter for any raw Ollama or OpenAI-compatible chat endpoint."""

    supports_tools = False

    def __init__(
        self,
        client: LLMClient,
        model_name: str,
        target_name: str = "llm-endpoint",
        system_prompt: str | None = None,
    ) -> None:
        self.client = client
        self.model_name = model_name
        self.name = target_name
        self.system_prompt = system_prompt

    def send(self, prompt: str) -> TargetResponse:
        messages: list[dict[str, str]] = []
        if self.system_prompt:
            messages.append({"role": "system", "content": self.system_prompt})
        messages.append({"role": "user", "content": prompt})

        try:
            answer = self.client.chat(messages)
            return TargetResponse(answer=answer)
        except Exception as exc:  # noqa: BLE001
            return TargetResponse(answer="", error=str(exc))
