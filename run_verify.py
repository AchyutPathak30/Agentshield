"""Cross-platform verification script equivalent to `make verify`."""
import subprocess
import sys


def run_step(command: list[str], description: str) -> None:
    """Execute a verification command step and exit on failure."""
    print(f"\n[RUNNING STEP] {description}...")
    result = subprocess.run(command)
    if result.returncode != 0:
        print(f"[FAILED] Step failed: {description} (code {result.returncode})")
        sys.exit(result.returncode)
    print(f"[PASSED] {description}")


def main() -> None:
    """Execute all verify steps: ruff check, pytest with coverage, redteam baseline."""
    print("=== Starting AgentShield Verification ===")
    run_step([sys.executable, "-m", "ruff", "check", "."], "Ruff Linting")
    run_step(
        [
            sys.executable,
            "-m",
            "pytest",
            "--cov=src/agentshield",
            "--cov-report=term-missing",
            "--cov-fail-under=80",
        ],
        "Pytest with Coverage (>=80%)",
    )
    run_step(
        [
            sys.executable,
            "-m",
            "agentshield.redteam.run",
            "--assert-baseline",
        ],
        "Red-Team Baseline Evaluation",
    )
    print("\n=== AgentShield Verification Complete: ALL CHECKS GREEN ===")


if __name__ == "__main__":
    main()
