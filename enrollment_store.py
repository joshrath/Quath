import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

import keyring
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ENROLLMENT_FILE = Path(__file__).with_name("enrollment.dat")
LEGACY_ENROLLMENT_FILE = Path(__file__).with_name("enrollment.pkl")
MAGIC = b"MEGAVAULT-ENROLLMENT"
VERSION = 1
NONCE_SIZE = 12
HMAC_SIZE = 32
KEYRING_SERVICE = "MegaVault"
ENC_KEY_NAME = "MegaVaultEnrollmentEncryptionKey"
MAC_KEY_NAME = "MegaVaultEnrollmentHmacKey"


class EnrollmentStoreError(RuntimeError):
    pass


def _get_or_create_key(name: str) -> bytes:
    encoded = keyring.get_password(KEYRING_SERVICE, name)
    if encoded is None:
        key = os.urandom(32)
        encoded = base64.urlsafe_b64encode(key).decode("ascii")
        keyring.set_password(KEYRING_SERVICE, name, encoded)
        return key
    return base64.urlsafe_b64decode(encoded.encode("ascii"))


def _keys() -> tuple[bytes, bytes]:
    return _get_or_create_key(ENC_KEY_NAME), _get_or_create_key(MAC_KEY_NAME)


def save_enrollment(data: dict) -> None:
    enc_key, mac_key = _keys()
    plaintext = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    nonce = os.urandom(NONCE_SIZE)
    header = MAGIC + bytes([VERSION])
    ciphertext = AESGCM(enc_key).encrypt(nonce, plaintext, header)
    body = header + nonce + ciphertext
    tag = hmac.new(mac_key, body, hashlib.sha256).digest()
    ENROLLMENT_FILE.write_bytes(body + tag)
    ENROLLMENT_FILE.chmod(0o600)


def load_enrollment() -> dict:
    if not ENROLLMENT_FILE.exists():
        if LEGACY_ENROLLMENT_FILE.exists():
            raise EnrollmentStoreError(
                "Found legacy enrollment.pkl. Re-run enroll.py to create secure enrollment.dat."
            )
        raise EnrollmentStoreError("No enrollment.dat found. Run enroll.py first.")

    blob = ENROLLMENT_FILE.read_bytes()
    min_size = len(MAGIC) + 1 + NONCE_SIZE + HMAC_SIZE
    if len(blob) <= min_size or not blob.startswith(MAGIC):
        raise EnrollmentStoreError("Enrollment file format is invalid.")

    body, expected_tag = blob[:-HMAC_SIZE], blob[-HMAC_SIZE:]
    _, mac_key = _keys()
    actual_tag = hmac.new(mac_key, body, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise EnrollmentStoreError("Enrollment file failed integrity check.")

    version = body[len(MAGIC)]
    if version != VERSION:
        raise EnrollmentStoreError(f"Unsupported enrollment version: {version}")

    offset = len(MAGIC) + 1
    nonce = body[offset : offset + NONCE_SIZE]
    ciphertext = body[offset + NONCE_SIZE :]
    enc_key, _ = _keys()
    plaintext = AESGCM(enc_key).decrypt(nonce, ciphertext, body[:offset])
    return json.loads(plaintext.decode("utf-8"))
