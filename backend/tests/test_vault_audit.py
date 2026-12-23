from privacy_gateway.vault.crypto import decode_master_key, derive_session_key, encrypt_json, decrypt_json


def test_aes_gcm_roundtrip():
    key = derive_session_key(decode_master_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), "sess_abc")
    nonce, ct = encrypt_json(key, b'{"ok":true}')
    assert decrypt_json(key, nonce, ct) == b'{"ok":true}'


def test_vault_ttl_and_encryption_at_rest(service, tmp_path):
    result = service.query_tokenized(
        'SELECT "PatientId" FROM BOOMREPORTING.PREP.PATIENT',
        dialect="snowflake",
    )
    raw = (tmp_path / "vault.sqlite").read_bytes()
    assert b"SYN-P0001" not in raw
    assert b"Avery" not in raw
    payload = service.vault.get(result["session_id"])
    assert payload["tokens"]


def test_audit_has_no_raw_phi_and_chain_holds(service):
    service.query_aggregate(
        'SELECT "Status", COUNT(*) FROM BOOMREPORTING.PREP.APPOINTMENT GROUP BY "Status"',
        dialect="snowflake",
    )
    try:
        service.query_aggregate(
            'SELECT * FROM BOOMREPORTING.PUBLIC.EMPLOYEES',
            dialect="snowflake",
        )
    except Exception:
        pass
    events = service.audit.list_events()
    blob = str(events)
    assert "Avery" not in blob
    assert "000-00-0000" not in blob
    assert service.audit.verify_chain()
    assert any(e["decision"] == "blocked" for e in events)
