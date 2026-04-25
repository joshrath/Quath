import json

import pytest

from audit_logger import AuthAuditLogger, AuditTamperError


@pytest.fixture()
def fake_keyring(monkeypatch):
    store: dict[tuple[str, str], str] = {}

    def get_password(service: str, name: str):
        return store.get((service, name))

    def set_password(service: str, name: str, value: str):
        store[(service, name)] = value

    monkeypatch.setattr("audit_logger.keyring.get_password", get_password)
    monkeypatch.setattr("audit_logger.keyring.set_password", set_password)
    return store


def test_audit_logger_writes_encrypted_chain_and_verifies(tmp_path, fake_keyring):
    log_path = tmp_path / "audit.log"
    logger = AuthAuditLogger(log_path)
    logger.log_event("unlock_attempt", "failed", failure_count=1, retry_after_seconds=2)
    logger.log_event("unlock_attempt", "success")

    raw = log_path.read_text(encoding="utf-8")
    assert "unlock_attempt" not in raw
    assert "failed" not in raw
    logger.verify_integrity()


def test_audit_logger_detects_tampering(tmp_path, fake_keyring):
    log_path = tmp_path / "audit.log"
    logger = AuthAuditLogger(log_path)
    logger.log_event("unlock_attempt", "failed", failure_count=1, retry_after_seconds=2)
    logger.log_event("unlock_decision", "lockout_triggered", locked=True)

    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    records[1]["ct"] = records[1]["ct"][:-2] + "AA"
    log_path.write_text(
        "\n".join(json.dumps(item, sort_keys=True, separators=(",", ":")) for item in records)
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(AuditTamperError):
        logger.verify_integrity()

