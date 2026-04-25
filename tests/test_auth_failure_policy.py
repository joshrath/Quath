from auth_failure_policy import AuthFailurePolicy


def test_backoff_precheck_and_progression(tmp_path):
    state_file = tmp_path / "auth-state.json"
    policy = AuthFailurePolicy(
        state_file=state_file, base_backoff_seconds=2, max_backoff_seconds=60
    )

    t0 = 1_000.0
    first = policy.record_failure(now=t0)
    assert first.failure_count == 1
    assert first.retry_after_seconds == 2

    blocked = policy.precheck(now=t0 + 0.3)
    assert blocked.retry_after_seconds == 2
    assert not blocked.locked

    allowed = policy.precheck(now=t0 + 2.1)
    assert allowed.retry_after_seconds == 0
    assert not allowed.locked

    second = policy.record_failure(now=t0 + 2.2)
    assert second.failure_count == 2
    assert second.retry_after_seconds == 4


def test_lockout_at_threshold_and_reset(tmp_path):
    state_file = tmp_path / "auth-state.json"
    policy = AuthFailurePolicy(state_file=state_file, lockout_threshold=3)

    policy.record_failure(now=10.0)
    policy.record_failure(now=20.0)
    third = policy.record_failure(now=30.0)
    assert third.locked
    assert third.lockout_triggered
    assert third.failure_count == 3

    locked = policy.precheck(now=60.0)
    assert locked.locked
    assert locked.retry_after_seconds == 0

    policy.reset()
    after_reset = policy.precheck(now=61.0)
    assert not after_reset.locked
    assert after_reset.failure_count == 0


def test_state_persists_between_instances(tmp_path):
    state_file = tmp_path / "auth-state.json"
    first = AuthFailurePolicy(state_file=state_file, lockout_threshold=10)
    first.record_failure(now=100.0)
    first.record_failure(now=105.0)

    second = AuthFailurePolicy(state_file=state_file, lockout_threshold=10)
    status = second.precheck(now=106.0)
    assert status.failure_count == 2


def test_wipe_hook_default_safe_disabled(tmp_path, capsys):
    state_file = tmp_path / "auth-state.json"
    policy = AuthFailurePolicy(state_file=state_file, wipe_on_lockout=False)

    did_run = policy.execute_lockout_wipe_hook()
    assert not did_run
    output = capsys.readouterr().out
    assert "skipped" in output.lower()


def test_wipe_hook_runs_when_explicitly_enabled(tmp_path, capsys):
    state_file = tmp_path / "auth-state.json"
    policy = AuthFailurePolicy(state_file=state_file, wipe_on_lockout=True)

    did_run = policy.execute_lockout_wipe_hook()
    assert did_run
    output = capsys.readouterr().out
    assert "LOCKOUT_WIPE_HOOK_TRIGGERED" in output
