# AgentShield Development Rules and Autonomous Loop Protocol

## Core Rules
1. **Autonomous Operation**: Do not ask for user permission, confirmation, or review during execution. Make necessary decisions, record assumptions in one line in `docs/LOOP_LOG.md`, and proceed. Only conclude when the Definition of Done is fully met or if the single allowed blocker occurs (external dependency clone failure).
2. **Sequential Single-Agent Execution**: Use one agent operating sequentially. Never spawn parallel agents or subagents that modify files concurrently.
3. **Execution Environment**:
   - Run commands non-interactively in the integrated terminal with a 300-second timeout.
   - Use the local `.venv` Python virtual environment. Never install packages globally.
   - Never touch real credentials, send real emails, or make real network calls in application code or tests.
4. **Strict Local Git Governance**:
   - `git init` locally; make descriptive local commits per phase.
   - **NEVER** run `git push`, never configure or add a remote, never use the `gh` CLI, never publish code externally.
5. **Teammate Code Boundary**:
   - Files in `src/agentshield/shield/` (`gateway.py`, `input_guard.py`, `output_guard.py`, `audit.py`) belong to teammate Achyut and are vendored directly from `external/Agentshield`.
   - **NEVER** edit files under `src/agentshield/shield/`. Document bugs, gaps, or findings in `docs/INTEGRATION_NOTES.md`.
6. **Integrity & Test Discipline**:
   - Never weaken tests, delete tests, loosen thresholds, or hardcode expected metrics to force green builds.
   - Never special-case attack IDs or inputs in agent production code.
   - If a test itself is provably wrong, fix it and record the exact justification in `docs/LOOP_LOG.md`.
7. **Code Quality**:
   - Python 3.11+, type hints throughout, small focused functions, docstrings on public items, ruff-clean formatting and linting.
8. **Artifacts & Tracking**:
   - Maintain the Task List artifact in sync with `docs/PLAN.md`.
   - Conclude with a Walkthrough artifact summarizing the scorecard, commands, and findings.

---

## Autonomous Loop Protocol (Per Phase)
0. **Bootstrap**: Ensure git, `.venv`, vendored shield files, `AGENTS.md`, and docs (`PLAN.md`, `LOOP_LOG.md`, `BLOCKERS.md`, `INTEGRATION_NOTES.md`) are initialized.
1. **PLAN**: Log phase goal and gate definition (2-3 lines) in `docs/LOOP_LOG.md`.
2. **TEST FIRST**: Author failing unit / integration tests specifying the gate criteria.
3. **BUILD**: Implement the minimal, clean code required to satisfy the specification.
4. **VERIFY**: Run `make verify` (or equivalent verification script: ruff check, pytest with coverage, redteam baseline assertions).
5. **READ**: If red, inspect ONLY the first failure and log the exact root cause in one line in `docs/LOOP_LOG.md`. Avoid shotgun edits.
6. **FIX**: Fix the root cause in code. Re-verify.
7. **CAP**: Limit to maximum 8 verify runs per phase. If still unresolved, document in `docs/BLOCKERS.md`, move to next independent phase, and revisit at the end.
8. **GREEN**: Commit locally (`phase-N: summary`), check off item in `docs/PLAN.md` and Task List artifact, record iterations in `docs/LOOP_LOG.md`, and proceed to the next phase immediately.

---

## Definition of Done (DoD)
- Every phase marked completed in `docs/PLAN.md` and `docs/BLOCKERS.md` is empty (or items documented).
- `make verify` runs clean and green **twice consecutively**, producing identical `metrics` in `results/scorecard.json` (determinism).
- Zero git remotes configured (`git remote -v` outputs nothing), valid local git commit history.
- Final Walkthrough artifact presenting scorecard table, assumptions, findings for Achyut, and execution instructions.
