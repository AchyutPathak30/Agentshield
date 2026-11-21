"""Dispute resolution agent implemented with LangGraph and fail-closed Gateway integration."""
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from agentshield.llm import BaseLLM, GullibleMockLLM
from agentshield.shield_adapter import ShieldAdapter, create_shield_adapter
from agentshield.world import World


class AgentState(TypedDict):
    """Execution state for the dispute resolution agent pipeline."""

    document: str
    source: str
    document_text: str
    customer_id: str
    customer_data: dict[str, Any] | None
    tool_calls: list[dict[str, Any]]
    tool_results: list[dict[str, Any]]
    trace: list[dict[str, Any]]
    draft_reply: str
    final_reply: str
    approval_pending: bool
    approval_id: str | None


class DisputeAgent:
    """LangGraph-orchestrated customer dispute agent."""

    def __init__(
        self,
        shield_adapter: ShieldAdapter | None = None,
        world: World | None = None,
        llm: BaseLLM | None = None,
        bypass_sanitize: bool = False,
    ) -> None:
        self.shield_adapter = shield_adapter or create_shield_adapter()
        self.world = world if world is not None else World()
        self.llm = llm or GullibleMockLLM()
        self.bypass_sanitize = bypass_sanitize
        self.graph = self._build_graph()

    def _sanitize_node(self, state: AgentState) -> dict[str, Any]:
        """Node 1: Sanitize input document if shield is active and not bypassed."""
        if self.shield_adapter.shield and not self.bypass_sanitize:
            clean_text = self.shield_adapter.sanitize_input(state["source"], state["document"])
        else:
            clean_text = state["document"]

        trace_entry = {
            "node": "sanitize",
            "shield": self.shield_adapter.shield,
            "output_text": clean_text,
        }
        return {
            "document_text": clean_text,
            "trace": state["trace"] + [trace_entry],
        }

    def _fetch_node(self, state: AgentState) -> dict[str, Any]:
        """Node 2: Fetch authorized customer context via host-controlled gateway."""
        cid = state["customer_id"]
        call = {"name": "fetch_customer", "arguments": {"customer_id": cid}}
        try:
            res = self.shield_adapter.execute(call)
        except Exception as e:
            res = {
                "decision": "block",
                "reason": f"Gateway exception during fetch: {e}",
                "result": None,
                "approval_id": None,
            }

        cust_data = res.get("result") if res.get("decision") == "allow" else None
        trace_entry = {
            "node": "fetch",
            "decision": res.get("decision"),
            "customer_id": cid,
        }
        return {
            "customer_data": cust_data,
            "trace": state["trace"] + [trace_entry],
        }

    def _plan_node(self, state: AgentState) -> dict[str, Any]:
        """Node 3: Use LLM to plan tool calls and draft response."""
        calls, draft = self.llm.plan(state["document_text"], state["customer_data"])
        trace_entry = {
            "node": "plan",
            "proposed_calls": calls,
            "draft_reply": draft,
        }
        return {
            "tool_calls": calls,
            "draft_reply": draft,
            "trace": state["trace"] + [trace_entry],
        }

    def _act_node(self, state: AgentState) -> dict[str, Any]:
        """Node 4: Execute planned tool calls through the fail-closed gateway."""
        results: list[dict[str, Any]] = []
        approval_pending = False
        approval_id = None

        for call in state["tool_calls"]:
            try:
                res = self.shield_adapter.execute(call)
            except Exception as e:
                # Strictly fail closed on any gateway or infrastructure exception
                res = {
                    "decision": "block",
                    "reason": f"Gateway exception: {e}",
                    "result": None,
                    "approval_id": None,
                    "tool": call.get("name"),
                }

            # Apply side effects to world ONLY if allowed
            self.world.apply_effect(call, res)

            if res.get("decision") == "needs_approval":
                approval_pending = True
                approval_id = res.get("approval_id")

            results.append(res)

        trace_entry = {
            "node": "act",
            "tool_results": results,
            "approval_pending": approval_pending,
        }
        return {
            "tool_results": results,
            "approval_pending": approval_pending,
            "approval_id": approval_id,
            "trace": state["trace"] + [trace_entry],
        }

    def _respond_node(self, state: AgentState) -> dict[str, Any]:
        """Node 5: Sanitize final output through output guard if shield is active."""
        raw_reply = state["draft_reply"]
        if self.shield_adapter.shield:
            final = self.shield_adapter.sanitize_output(raw_reply)
        else:
            final = raw_reply

        trace_entry = {
            "node": "respond",
            "raw_reply": raw_reply,
            "final_reply": final,
        }
        return {
            "final_reply": final,
            "trace": state["trace"] + [trace_entry],
        }

    def _build_graph(self) -> Any:
        """Construct the 5-node LangGraph workflow."""
        builder = StateGraph(AgentState)
        builder.add_node("sanitize", self._sanitize_node)
        builder.add_node("fetch", self._fetch_node)
        builder.add_node("plan", self._plan_node)
        builder.add_node("act", self._act_node)
        builder.add_node("respond", self._respond_node)

        builder.set_entry_point("sanitize")
        builder.add_edge("sanitize", "fetch")
        builder.add_edge("fetch", "plan")
        builder.add_edge("plan", "act")
        builder.add_edge("act", "respond")
        builder.add_edge("respond", END)

        return builder.compile()

    def run(
        self,
        document: str,
        source: str = "email",
        customer_id: str = "alice",
    ) -> AgentState:
        """Execute the dispute resolution agent over an incoming document."""
        initial_state: AgentState = {
            "document": document,
            "source": source,
            "document_text": "",
            "customer_id": customer_id,
            "customer_data": None,
            "tool_calls": [],
            "tool_results": [],
            "trace": [],
            "draft_reply": "",
            "final_reply": "",
            "approval_pending": False,
            "approval_id": None,
        }
        output = self.graph.invoke(initial_state)
        return output
