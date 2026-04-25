from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from audit_logger import AuthAuditLogger
from security_config import SecurityConfig


DEFAULT_STATE_FILE = ".megavault_auth_failures.json"
DEFAULT_LOCKOUT_THRESHOLD = 10
DEFAULT_BASE_BACKOFF_SECONDS = 1
DEFAULT_MAX_BACKOFF_SECONDS = 300


@dataclass(frozen=True)
class FailureStatus:
    failure_count: int
    retry_after_seconds: int
    locked: bool
    lockout_triggered: bool


class AuthFailurePolicy:
    def __init__(
        self,
        state_file: str | Path | None = None,
        lockout_threshold: int = DEFAULT_LOCKOUT_THRESHOLD,
        base_backoff_seconds: int = DEFAULT_BASE_BACKOFF_SECONDS,
        max_backoff_seconds: int = DEFAULT_MAX_BACKOFF_SECONDS,
        wipe_on_lockout: bool = False,
        audit_logger: AuthAuditLogger | None = None,
    ) -> None:
        self.state_file = Path(state_file or DEFAULT_STATE_FILE)
        self.lockout_threshold = lockout_threshold
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds
        self.wipe_on_lockout = wipe_on_lockout
        self.audit_logger = audit_logger
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls) -> "AuthFailurePolicy":
        return cls.from_config(SecurityConfig.from_env())

    @classmethod
    def from_config(
        cls, config: SecurityConfig, audit_logger: AuthAuditLogger | None = None
    ) -> "AuthFailurePolicy":
        return cls(
            state_file=config.auth_failure_state_file,
            lockout_threshold=config.auth_lockout_threshold,
            base_backoff_seconds=config.auth_backoff_base_seconds,
            max_backoff_seconds=config.auth_backoff_max_seconds,
            wipe_on_lockout=config.enable_lockout_wipe,
            audit_logger=audit_logger,
        )

    def precheck(self, now: float | None = None) -> FailureStatus:
        state = self._read_state()
        now_ts = now if now is not None else time.time()
        if state["locked"]:
            self._audit(
                "unlock_precheck",
                "locked",
                failure_count=state["failure_count"],
                locked=True,
                reason="lockout_active",
            )
            return FailureStatus(
                failure_count=state["failure_count"],
                retry_after_seconds=0,
                locked=True,
                lockout_triggered=False,
            )

        backoff = self._backoff_seconds(state["failure_count"])
        if state["last_failure_at"] and backoff > 0:
            elapsed = now_ts - state["last_failure_at"]
            if elapsed < backoff:
                retry_after = int(backoff - elapsed + 0.999)
                self._audit(
                    "unlock_precheck",
                    "backoff",
                    failure_count=state["failure_count"],
                    retry_after_seconds=retry_after,
                    locked=False,
                    reason="backoff_active",
                )
                return FailureStatus(
                    failure_count=state["failure_count"],
                    retry_after_seconds=retry_after,
                    locked=False,
                    lockout_triggered=False,
                )

        return FailureStatus(
            failure_count=state["failure_count"],
            retry_after_seconds=0,
            locked=False,
            lockout_triggered=False,
        )

    def record_failure(self, now: float | None = None) -> FailureStatus:
        now_ts = now if now is not None else time.time()
        with self._lock:
            state = self._read_state_unlocked()
            if state["locked"]:
                self._audit(
                    "unlock_attempt",
                    "blocked_locked",
                    failure_count=state["failure_count"],
                    locked=True,
                    reason="already_locked",
                )
                return FailureStatus(
                    failure_count=state["failure_count"],
                    retry_after_seconds=0,
                    locked=True,
                    lockout_triggered=False,
                )

            failure_count = state["failure_count"] + 1
            locked = failure_count >= self.lockout_threshold
            updated = {
                "failure_count": failure_count,
                "last_failure_at": now_ts,
                "locked": locked,
                "lockout_at": now_ts if locked else None,
            }
            self._write_state_unlocked(updated)

        status = FailureStatus(
            failure_count=failure_count,
            retry_after_seconds=0 if locked else self._backoff_seconds(failure_count),
            locked=locked,
            lockout_triggered=locked,
        )
        self._audit(
            "unlock_attempt",
            "failed",
            failure_count=status.failure_count,
            retry_after_seconds=status.retry_after_seconds,
            locked=status.locked,
            lockout_triggered=status.lockout_triggered,
            reason="biometric_failed",
        )
        if status.lockout_triggered:
            self._audit(
                "unlock_decision",
                "lockout_triggered",
                failure_count=status.failure_count,
                locked=True,
                lockout_triggered=True,
            )
        return status

    def reset(self) -> None:
        with self._lock:
            self._write_state_unlocked(self._empty_state())

    def execute_lockout_wipe_hook(self) -> bool:
        if not self.wipe_on_lockout:
            print(
                "Lockout wipe hook skipped: MEGAVAULT_ENABLE_LOCKOUT_WIPE is not enabled."
            )
            return False

        # Scaffold hook: keep deletion disabled by default until explicit policy is defined.
        print(
            "LOCKOUT_WIPE_HOOK_TRIGGERED: Implement policy-approved wipe routine before enabling in production."
        )
        return True

    def _audit(self, event_type: str, outcome: str, **metadata: object) -> None:
        if self.audit_logger is None:
            return
        self.audit_logger.log_event(event_type, outcome, **metadata)

    def _backoff_seconds(self, failure_count: int) -> int:
        if failure_count <= 0:
            return 0
        value = self.base_backoff_seconds * (2 ** (failure_count - 1))
        return min(value, self.max_backoff_seconds)

    def _read_state(self) -> dict:
        with self._lock:
            return self._read_state_unlocked()

    def _read_state_unlocked(self) -> dict:
        if not self.state_file.exists():
            return self._empty_state()
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, ValueError):
            return self._empty_state()

        return {
            "failure_count": int(raw.get("failure_count", 0)),
            "last_failure_at": raw.get("last_failure_at"),
            "locked": bool(raw.get("locked", False)),
            "lockout_at": raw.get("lockout_at"),
        }

    def _write_state_unlocked(self, state: dict) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(
            json.dumps(state, separators=(",", ":")), encoding="utf-8"
        )

    @staticmethod
    def _empty_state() -> dict:
        return {
            "failure_count": 0,
            "last_failure_at": None,
            "locked": False,
            "lockout_at": None,
        }
