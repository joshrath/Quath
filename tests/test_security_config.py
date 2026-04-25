from security_config import SecurityConfig


def test_security_config_defaults(monkeypatch):
    env_keys = [
        "MEGAVAULT_SESSION_TTL_SECONDS",
        "MEGAVAULT_AUTO_LOCK_SECONDS",
        "MEGAVAULT_AUTH_FAILURE_STATE_FILE",
        "MEGAVAULT_AUTH_LOCKOUT_THRESHOLD",
        "MEGAVAULT_AUTH_BACKOFF_BASE_SECONDS",
        "MEGAVAULT_AUTH_BACKOFF_MAX_SECONDS",
        "MEGAVAULT_ENABLE_LOCKOUT_WIPE",
        "MEGAVAULT_AUDIT_LOG_PATH",
    ]
    for key in env_keys:
        monkeypatch.delenv(key, raising=False)

    config = SecurityConfig.from_env()
    assert config.session_ttl_seconds == 60
    assert config.auto_lock_seconds == 300
    assert str(config.auth_failure_state_file) == ".megavault_auth_failures.json"
    assert config.auth_lockout_threshold == 10
    assert config.auth_backoff_base_seconds == 1
    assert config.auth_backoff_max_seconds == 300
    assert config.enable_lockout_wipe is False
    assert str(config.audit_log_path) == ".megavault_auth_audit.log"


def test_security_config_overrides(monkeypatch):
    monkeypatch.setenv("MEGAVAULT_SESSION_TTL_SECONDS", "120")
    monkeypatch.setenv("MEGAVAULT_AUTO_LOCK_SECONDS", "45")
    monkeypatch.setenv("MEGAVAULT_AUTH_FAILURE_STATE_FILE", "/tmp/auth-state.json")
    monkeypatch.setenv("MEGAVAULT_AUTH_LOCKOUT_THRESHOLD", "7")
    monkeypatch.setenv("MEGAVAULT_AUTH_BACKOFF_BASE_SECONDS", "3")
    monkeypatch.setenv("MEGAVAULT_AUTH_BACKOFF_MAX_SECONDS", "90")
    monkeypatch.setenv("MEGAVAULT_ENABLE_LOCKOUT_WIPE", "true")
    monkeypatch.setenv("MEGAVAULT_AUDIT_LOG_PATH", "/tmp/auth-audit.log")

    config = SecurityConfig.from_env()
    assert config.session_ttl_seconds == 120
    assert config.auto_lock_seconds == 45
    assert str(config.auth_failure_state_file) == "/tmp/auth-state.json"
    assert config.auth_lockout_threshold == 7
    assert config.auth_backoff_base_seconds == 3
    assert config.auth_backoff_max_seconds == 90
    assert config.enable_lockout_wipe is True
    assert str(config.audit_log_path) == "/tmp/auth-audit.log"

