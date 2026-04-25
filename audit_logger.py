from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any

import keyring
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


VERSION = 1
KEYRING_SERVICE = "MegaVault"
ENC_KEY_NAME = "MegaVaultAuditEncryptionKey"
MAC_KEY_NAME = "MegaVaultAuditHmacKey"
ANCHOR_NAME = "MegaVaultAuditChainAnchor"
NONCE_SIZE = 12
GENESIS_HASH = "0" * 64
ALLOWED_META_KEYS = {
    "failure_count",
    "retry_after_seconds",
    "locked",
    "lockout_triggered",
    "reason",
}


class AuditTamperError(RuntimeError):
    pass


def _get_or_create_key(name: str) -> bytes:
    encoded = keyring.get_password(KEYRING_SERVICE, name)
    if encoded is None:
        key = os.urandom(32)
        encoded = base64.urlsafe_b64encode(key).decode("ascii")
        keyring.set_password(KEYRING_SERVICE, name, encoded)
        return key
    return base64.urlsafe_b64decode(encoded.encode("ascii"))


class AuthAuditLogger:
    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self._enc_key = _get_or_create_key(ENC_KEY_NAME)
        self._mac_key = _get_or_create_key(MAC_KEY_NAME)

    def log_event(self, event_type: str, outcome: str, **metadata: Any) -> None:
        event = {
            "ts": int(time.time()),
            "event_type": event_type,
            "outcome": outcome,
            "metadata": self._sanitize_metadata(metadata),
        }
        plaintext = json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._append_encrypted_entry(plaintext)

    def verify_integrity(self) -> None:
        _ = self._compute_tip_or_raise()

    def _sanitize_metadata(self, metadata: dict[str, Any]) -> dict[str, Any]:
        sanitized: dict[str, Any] = {}
        for key, value in metadata.items():
            if key not in ALLOWED_META_KEYS:
                continue
            if isinstance(value, (str, int, float, bool)) or value is None:
                sanitized[key] = value
            else:
                sanitized[key] = str(value)
        return sanitized

    def _append_encrypted_entry(self, plaintext: bytes) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        previous_tip = self._get_anchor_tip()
        file_tip = self._compute_tip_or_raise()
        if previous_tip and previous_tip != file_tip:
            raise AuditTamperError("Audit chain anchor mismatch; possible tampering.")

        prev_hash = file_tip
        nonce = os.urandom(NONCE_SIZE)
        aad = f"megavault-auth-audit-v{VERSION}".encode("ascii")
        ciphertext = AESGCM(self._enc_key).encrypt(nonce, plaintext, aad)
        mac = hmac.new(
            self._mac_key,
            prev_hash.encode("ascii") + nonce + ciphertext,
            hashlib.sha256,
        ).hexdigest()
        entry_hash = hashlib.sha256(
            prev_hash.encode("ascii") + bytes.fromhex(mac) + nonce + ciphertext
        ).hexdigest()
        record = {
            "v": VERSION,
            "prev": prev_hash,
            "n": base64.urlsafe_b64encode(nonce).decode("ascii"),
            "ct": base64.urlsafe_b64encode(ciphertext).decode("ascii"),
            "mac": mac,
            "entry": entry_hash,
        }
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
            handle.write("\n")
        self.log_path.chmod(0o600)
        self._set_anchor_tip(entry_hash)

    def _compute_tip_or_raise(self) -> str:
        if not self.log_path.exists():
            return GENESIS_HASH
        current = GENESIS_HASH
        with self.log_path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    nonce = base64.urlsafe_b64decode(record["n"].encode("ascii"))
                    ciphertext = base64.urlsafe_b64decode(record["ct"].encode("ascii"))
                    mac_hex = str(record["mac"])
                    expected_prev = str(record["prev"])
                    expected_entry = str(record["entry"])
                    version = int(record["v"])
                except (ValueError, KeyError, TypeError) as exc:
                    raise AuditTamperError(
                        f"Audit record parse error at line {line_number}."
                    ) from exc
                if version != VERSION:
                    raise AuditTamperError(
                        f"Unsupported audit record version at line {line_number}."
                    )
                if expected_prev != current:
                    raise AuditTamperError(
                        f"Audit chain break at line {line_number}: previous hash mismatch."
                    )
                calculated_mac = hmac.new(
                    self._mac_key,
                    current.encode("ascii") + nonce + ciphertext,
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(calculated_mac, mac_hex):
                    raise AuditTamperError(
                        f"Audit integrity check failed at line {line_number}."
                    )
                calculated_entry = hashlib.sha256(
                    current.encode("ascii") + bytes.fromhex(mac_hex) + nonce + ciphertext
                ).hexdigest()
                if not hmac.compare_digest(calculated_entry, expected_entry):
                    raise AuditTamperError(
                        f"Audit chain hash mismatch at line {line_number}."
                    )
                current = calculated_entry
        return current

    @staticmethod
    def _get_anchor_tip() -> str | None:
        return keyring.get_password(KEYRING_SERVICE, ANCHOR_NAME)

    @staticmethod
    def _set_anchor_tip(tip: str) -> None:
        keyring.set_password(KEYRING_SERVICE, ANCHOR_NAME, tip)

