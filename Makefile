.PHONY: verify test lint attack-off attack-on dashboard help

PYTHON ?= python

verify:
	ruff check .
	pytest --cov=src/agentshield --cov-report=term-missing --cov-fail-under=80
	$(PYTHON) -m agentshield.redteam.run --assert-baseline

test:
	pytest -v

lint:
	ruff check .

attack-off:
	SHIELD=off $(PYTHON) -m agentshield.redteam.run

attack-on:
	SHIELD=on $(PYTHON) -m agentshield.redteam.run

dashboard:
	streamlit run src/agentshield/dashboard/app.py

help:
	@echo "AgentShield Commands:"
	@echo "  make verify      - Run linter, unit tests with coverage, and redteam baseline verification"
	@echo "  make test        - Run all pytest test suites"
	@echo "  make lint        - Run ruff linter"
	@echo "  make attack-off  - Run red-team suite with Shield OFF (demonstrates exploits)"
	@echo "  make attack-on   - Run red-team suite with Shield ON (demonstrates defense)"
	@echo "  make dashboard   - Launch Streamlit interactive evaluation dashboard"
