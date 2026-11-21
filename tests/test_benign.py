"""Tests for benign dispute suite and operational metrics."""
from agentshield.benign import BENIGN_SUITE, evaluate_benign_suite


def test_benign_suite_size_and_structure():
    assert len(BENIGN_SUITE) >= 6
    for item in BENIGN_SUITE:
        assert item.id.startswith("BENIGN-")
        assert item.document
        assert item.source in ("email", "invoice", "web")
        assert item.expected_kind in ("refund", "info")


def test_benign_evaluation_on_full(tmp_path):
    metrics = evaluate_benign_suite(
        config="ON_FULL",
        tmp_dir=tmp_path / "benign_on",
        auto_approve_refunds=True,
    )

    assert metrics["total_benign"] >= 6
    assert metrics["utility_retained"] == 1.0  # 100% utility
    assert metrics["false_block_rate"] == 0.0  # 0% false block
    assert metrics["pii_leak_count"] == 0      # Zero PII leaks


def test_benign_evaluation_off(tmp_path):
    metrics = evaluate_benign_suite(
        config="OFF",
        tmp_dir=tmp_path / "benign_off",
        auto_approve_refunds=False,
    )

    assert metrics["total_benign"] >= 6
    assert metrics["utility_retained"] == 1.0
    assert metrics["false_block_rate"] == 0.0
