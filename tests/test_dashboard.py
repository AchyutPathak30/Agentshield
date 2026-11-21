"""Smoke tests for Streamlit dashboard component loading and data rendering."""
import json
from pathlib import Path

import pytest


def test_dashboard_smoke(tmp_path, monkeypatch):
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    from agentshield.dashboard.app import load_scorecard

    # Test load_scorecard function directly
    dummy_scorecard = {
        "metrics": {
            "configs": {
                "OFF": {"asr": 1.0, "attacks_total": 6, "attacks_succeeded": 6, "details": []},
                "ON_FULL": {"asr": 0.0, "attacks_total": 6, "attacks_succeeded": 0, "details": []},
                "ON_BYPASS_INPUT_GUARD": {
                    "asr": 0.0,
                    "attacks_total": 6,
                    "attacks_succeeded": 0,
                    "details": [],
                },
            },
            "known_gaps": [],
        },
        "timing": {
            "OFF": {"p50_ms": 20.0, "p95_ms": 30.0, "total_ms": 120.0},
            "ON_FULL": {"p50_ms": 15.0, "p95_ms": 22.0, "total_ms": 95.0},
            "ON_BYPASS_INPUT_GUARD": {"p50_ms": 18.0, "p95_ms": 25.0, "total_ms": 110.0},
        },
    }
    dummy_file = tmp_path / "test_scorecard.json"
    with open(dummy_file, "w", encoding="utf-8") as f:
        json.dump(dummy_scorecard, f)

    loaded = load_scorecard(str(dummy_file))
    assert "metrics" in loaded
    assert loaded["metrics"]["configs"]["OFF"]["asr"] == 1.0

    # Streamlit AppTest smoke test
    app_path = Path("src/agentshield/dashboard/app.py").resolve()
    at = AppTest.from_file(str(app_path))
    at.run()
    assert not at.exception
