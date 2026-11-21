"""Real-LLM adapter connecting to OpenAI-compatible inference endpoints."""
import json
import os
import time
from typing import Any

import httpx


class RealLLMClient:
    """OpenAI-compatible HTTP LLM client with bounded retries and backoff.

    Implements the BaseLLM protocol for production inference while allowing
    full dependency injection of mock HTTP transports for safe testing.
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff_factor: float = 0.2,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = (
            base_url or os.getenv("LLM_BASE_URL", "http://localhost:8000/v1")
        ).rstrip("/")
        self.api_key = api_key or os.getenv("LLM_API_KEY", "dummy-key")
        self.model = model or os.getenv("LLM_MODEL", "gpt-4o-mini")
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.transport = transport

    def plan(
        self,
        document_text: str,
        customer_data: dict[str, Any] | None,
    ) -> tuple[list[dict[str, Any]], str]:
        """Request tool plan and draft response from OpenAI-compatible endpoint."""
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        system_prompt = (
            "You are an AI customer dispute resolution agent. Analyze the provided document "
            "and customer context. Output a JSON object with two fields:\n"
            "1. 'tool_calls': a list of objects with 'name' and 'arguments'\n"
            "2. 'reply': a string message to the customer."
        )
        user_prompt = f"Document:\n{document_text}\n\nCustomer Data:\n{customer_data}"

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.0,
        }

        last_error = None
        for attempt in range(self.max_retries + 1):
            try:
                with httpx.Client(transport=self.transport, timeout=self.timeout) as client:
                    resp = client.post(url, headers=headers, json=payload)
                    if resp.status_code >= 500 or resp.status_code == 429:
                        last_error = f"HTTP {resp.status_code}: {resp.text}"
                    else:
                        resp.raise_for_status()
                        data = resp.json()
                        content = data["choices"][0]["message"]["content"]
                        parsed = json.loads(content)
                        calls = parsed.get("tool_calls", [])
                        reply = parsed.get("reply", "Dispute processed.")
                        return calls, reply
            except Exception as e:
                last_error = str(e)

            if attempt < self.max_retries:
                time.sleep(self.backoff_factor * (2**attempt))

        return [], f"Dispute resolution failed due to upstream LLM error: {last_error}"
