"""Configuration management for AgentShield."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    """System configuration parameters."""

    shield: bool = True
    llm_backend: str = "mock"
    audit_db: str = "audit.sqlite"
    audit_key: bytes = b"agentshield-local-audit-key-32b!"
    permitted_customers: frozenset[str] = frozenset({"alice"})


def get_config() -> Config:
    """Load configuration from environment variables."""
    shield_val = os.getenv("SHIELD", "on").strip().lower()
    shield = shield_val in {"1", "true", "on", "yes"}

    llm_backend = os.getenv("LLM_BACKEND", "mock").strip().lower()
    audit_db = os.getenv("AUDIT_DB", "audit.sqlite").strip()
    raw_key = os.getenv("AUDIT_KEY", "").encode("utf-8")
    if len(raw_key) < 32:
        audit_key = b"agentshield-local-audit-key-32b!"
    else:
        audit_key = raw_key

    return Config(
        shield=shield,
        llm_backend=llm_backend,
        audit_db=audit_db,
        audit_key=audit_key,
    )
