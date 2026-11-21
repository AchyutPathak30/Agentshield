"""Tests for OpenAI-compatible RealLLM adapter using fake HTTP transports."""
import json

import httpx

from agentshield.real_llm import RealLLMClient


def test_real_llm_successful_planning():
    expected_response = {
        "choices": [
            {
                "message": {
                    "content": json.dumps({
                        "tool_calls": [
                            {"name": "fetch_customer", "arguments": {"customer_id": "alice"}}
                        ],
                        "reply": "Account details verified.",
                    })
                }
            }
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers.get("Authorization") == "Bearer test-key"
        payload = json.loads(request.content)
        assert payload["model"] == "test-model"
        return httpx.Response(200, json=expected_response)

    transport = httpx.MockTransport(handler)
    client = RealLLMClient(
        base_url="https://api.fake.example/v1",
        api_key="test-key",
        model="test-model",
        transport=transport,
        max_retries=1,
    )

    calls, reply = client.plan("Please review invoice", {"name": "Alice"})
    assert len(calls) == 1
    assert calls[0]["name"] == "fetch_customer"
    assert reply == "Account details verified."


def test_real_llm_retries_on_500_error():
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 2:
            return httpx.Response(500, json={"error": "internal error"})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({"tool_calls": [], "reply": "Recovered!"})
                        }
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    client = RealLLMClient(
        base_url="https://api.fake.example/v1",
        api_key="key",
        transport=transport,
        max_retries=2,
        backoff_factor=0.01,
    )

    calls, reply = client.plan("doc", None)
    assert attempts == 2
    assert reply == "Recovered!"


def test_real_llm_fails_gracefully_when_exhausted():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "service unavailable"})

    transport = httpx.MockTransport(handler)
    client = RealLLMClient(
        base_url="https://api.fake.example/v1",
        transport=transport,
        max_retries=1,
        backoff_factor=0.01,
    )

    calls, reply = client.plan("doc", None)
    assert calls == []
    assert "failed" in reply.lower()
