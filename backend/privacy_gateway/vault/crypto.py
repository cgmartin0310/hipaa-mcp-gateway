"""AES-256-GCM helpers with per-session derived keys."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def decode_master_key(value: str) -> bytes:
    raw = base64.b64decode(value)
    if len(raw) != 32:
        raise ValueError("VAULT_MASTER_KEY must decode to 32 bytes for AES-256-GCM")
    return raw


def derive_session_key(master_key: bytes, session_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"privacy-gateway-vault-v1",
        info=session_id.encode("utf-8"),
    ).derive(master_key)


def encrypt_json(session_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ciphertext = AESGCM(session_key).encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def decrypt_json(session_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return AESGCM(session_key).decrypt(nonce, ciphertext, None)


def hmac_token(session_key: bytes, prefix: str, real_id: str) -> str:
    digest = hmac.new(session_key, f"{prefix}:{real_id}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}_{digest[:10].upper()}"


def patient_date_offset(session_key: bytes, patient_id: str, min_days: int, max_days: int) -> int:
    digest = hmac.new(session_key, f"offset:{patient_id}".encode("utf-8"), hashlib.sha256).digest()
    span = max_days - min_days + 1
    magnitude = min_days + (int.from_bytes(digest[:4], "big") % span)
    sign = -1 if digest[4] % 2 == 0 else 1
    return sign * magnitude
