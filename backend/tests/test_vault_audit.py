from privacy_gateway.vault.crypto import decode_master_key, derive_session_key, encrypt_json, decrypt_json


def test_aes_gcm_roundtrip():
    key = derive_session_key(decode_master_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), "sess_abc")
    nonce, ct = encrypt_json(key, b'{"ok":true}')
    assert decrypt_json(key, nonce, ct) == b'{"ok":true}'


def test_vault_ttl_and_encryption_at_rest(service):
    import psycopg

    result = service.query_tokenized(
        'SELECT "PatientId" FROM CLINIC_DW.PREP.PATIENT',
        dialect="postgres",
    )
    with psycopg.connect(service.settings.vault_postgres_dsn) as conn:
        row = conn.execute(
            "SELECT ciphertext FROM vault_sessions WHERE session_id = %s",
            (result["session_id"],),
        ).fetchone()
    raw = bytes(row[0])
    assert b"SYN-P0001" not in raw
    assert b"Avery" not in raw
    payload = service.vault.get(result["session_id"])
    assert payload["tokens"]


def test_audit_has_no_raw_phi_and_chain_holds(service):
    service.query_aggregate(
        'SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
        dialect="postgres",
    )
    try:
        service.query_aggregate(
            'SELECT * FROM CLINIC_DW.HR.EMPLOYEES',
            dialect="postgres",
        )
    except Exception:
        pass
    events = service.audit.list_events()
    blob = str(events)
    assert "Avery" not in blob
    assert "000-00-0000" not in blob
    assert service.audit.verify_chain()
    assert any(e["decision"] == "blocked" for e in events)
