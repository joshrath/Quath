from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path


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
    ) -> None:
        self.state_file = Path(state_file or DEFAULT_STATE_FILE)
        self.lockout_threshold = lockout_threshold
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds
        self.wipe_on_lockout = wipe_on_lockout
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls) -> "AuthFailurePolicy":
        state_file = os.getenv("MEGAVAULT_AUTH_FAILURE_STATE_FILE", DEFAULT_STATE_FILE)
        lockout_threshold = int(
            os.getenv("MEGAVAULT_AUTH_LOCKOUT_THRESHOLD", DEFAULT_LOCKOUT_THRESHOLD)
        )
        base_backoff = int(
            os.getenv("MEGAVAULT_AUTH_BACKOFF_BASE_SECONDS", DEFAULT_BASE_BACKOFF_SECONDS)
        )
        max_backoff = int(
            os.getenv("MEGAVAULT_AUTH_BACKOFF_MAX_SECONDS", DEFAULT_MAX_BACKOFF_SECONDS)
        )
        wipe_on_lockout = os.getenv("MEGAVAULT_ENABLE_LOCKOUT_WIPE", "false").lower() in (
            "1",
            "true",
            "yes",
        )
        return cls(
            state_file=state_file,
            lockout_threshold=lockout_threshold,
            base_backoff_seconds=base_backoff,
            max_backoff_seconds=max_backoff,
            wipe_on_lockout=wipe_on_lockout,
        )

    def precheck(self, now: float | None = None) -> FailureStatus:
        state = self._read_state()
        now_ts = now if now is not None else time.time()
        if state["locked"]:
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
                return FailureStatus(
                    failure_count=state["failure_count"],
                    retry_after_seconds=int(backoff - elapsed + 0.999),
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

        return FailureStatus(
            failure_count=failure_count,
            retry_after_seconds=0 if locked else self._backoff_seconds(failure_count),
            locked=locked,
            lockout_triggered=locked,
        )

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
