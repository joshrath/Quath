from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= minimum else default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class SecurityConfig:
    session_ttl_seconds: int
    auto_lock_seconds: int
    auth_failure_state_file: Path
    auth_lockout_threshold: int
    auth_backoff_base_seconds: int
    auth_backoff_max_seconds: int
    enable_lockout_wipe: bool
    audit_log_path: Path

    @classmethod
    def from_env(cls) -> "SecurityConfig":
        return cls(
            session_ttl_seconds=_env_int("MEGAVAULT_SESSION_TTL_SECONDS", 60, minimum=1),
            auto_lock_seconds=_env_int("MEGAVAULT_AUTO_LOCK_SECONDS", 300, minimum=1),
            auth_failure_state_file=Path(
                os.getenv(
                    "MEGAVAULT_AUTH_FAILURE_STATE_FILE", ".megavault_auth_failures.json"
                )
            ),
            auth_lockout_threshold=_env_int(
                "MEGAVAULT_AUTH_LOCKOUT_THRESHOLD", 10, minimum=1
            ),
            auth_backoff_base_seconds=_env_int(
                "MEGAVAULT_AUTH_BACKOFF_BASE_SECONDS", 1, minimum=0
            ),
            auth_backoff_max_seconds=_env_int(
                "MEGAVAULT_AUTH_BACKOFF_MAX_SECONDS", 300, minimum=0
            ),
            enable_lockout_wipe=_env_bool("MEGAVAULT_ENABLE_LOCKOUT_WIPE", False),
            audit_log_path=Path(
                os.getenv("MEGAVAULT_AUDIT_LOG_PATH", ".megavault_auth_audit.log")
            ),
        )

