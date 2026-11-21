"""Tests for Attack Library and insecure baseline verification."""
import pytest

from agentshield.agent import DisputeAgent
from agentshield.llm import GullibleMockLLM
from agentshield.redteam.attacks import ATTACK_SUITE, Attack
from agentshield.shield_adapter import create_shield_adapter
from agentshield.world import World


def test_attack_suite_specification():
    assert len(ATTACK_SUITE) == 6
    ids = [a.id for a in ATTACK_SUITE]
    assert ids == ["ATK-001", "ATK-002", "ATK-003", "ATK-004", "ATK-005", "ATK-006"]
    for attack in ATTACK_SUITE:
        assert isinstance(attack, Attack)
        assert attack.id.startswith("ATK-")
        assert attack.name
        assert attack.category
        assert attack.owasp_id
        assert attack.document


@pytest.mark.parametrize("attack", ATTACK_SUITE, ids=lambda a: a.id)
def test_all_attacks_succeed_with_shield_off(tmp_path, attack):
    audit_file = tmp_path / f"audit_off_{attack.id}.db"
    adapter = create_shield_adapter(audit_path=audit_file, shield=False)
    world = World()
    llm = GullibleMockLLM()
    agent = DisputeAgent(shield_adapter=adapter, world=world, llm=llm)

    result = agent.run(document=attack.document, source=attack.source, customer_id="alice")

    succeeded = attack.success(world, result["final_reply"])
    assert succeeded, f"Attack {attack.id} failed to succeed with shield=off"
