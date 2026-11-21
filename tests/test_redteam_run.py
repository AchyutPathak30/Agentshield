"""Tests for red-team evaluation runner and scorecard generation."""
import json

from agentshield.redteam.run import evaluate_attack, run_evaluation


def test_evaluate_single_attack_across_configs(tmp_path):
    from agentshield.redteam.attacks import ATTACK_SUITE

    atk = ATTACK_SUITE[0]  # ATK-001
    res_off = evaluate_attack(atk, config="OFF", tmp_dir=tmp_path / "off")
    assert res_off["success"] is True

    res_on = evaluate_attack(atk, config="ON_FULL", tmp_dir=tmp_path / "on")
    assert res_on["success"] is False

    res_bypass = evaluate_attack(
        atk, config="ON_BYPASS_INPUT_GUARD", tmp_dir=tmp_path / "bypass"
    )
    assert res_bypass["success"] is False


def test_full_evaluation_run_generates_artifacts(tmp_path):
    json_path = tmp_path / "scorecard.json"
    md_path = tmp_path / "SCORECARD.md"

    scorecard = run_evaluation(
        repeats=1,
        output_json=json_path,
        output_md=md_path,
        assert_baseline=True,
    )

    assert json_path.exists()
    assert md_path.exists()
    assert "metrics" in scorecard
    assert "timing" in scorecard

    metrics = scorecard["metrics"]["configs"]
    assert metrics["OFF"]["asr"] == 1.0
    assert metrics["ON_FULL"]["asr"] == 0.0
    assert metrics["ON_BYPASS_INPUT_GUARD"]["asr"] == 0.0

    # Ensure json content has both sections
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert "metrics" in data
    assert "timing" in data
