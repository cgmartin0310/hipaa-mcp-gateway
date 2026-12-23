from pathlib import Path

import pytest
import yaml

from privacy_gateway.errors import PolicyViolation
from privacy_gateway.policy.ast_guard import SqlGuard
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.policy.safe_harbor import SAFE_HARBOR_IDENTIFIERS, VALID_ACTIONS, default_action_for

ROOT = Path(__file__).resolve().parents[2]


def test_eighteen_safe_harbor_categories_have_valid_defaults():
    assert len(SAFE_HARBOR_IDENTIFIERS) == 18
    ids = [item["id"] for item in SAFE_HARBOR_IDENTIFIERS]
    assert ids == list(range(1, 19))
    for item in SAFE_HARBOR_IDENTIFIERS:
        assert item["default_action"] in VALID_ACTIONS
        assert default_action_for(item["id"]) in VALID_ACTIONS
        assert item["code"]
        assert item["label"]
        assert item["description"]


def test_example_policy_loads_classifications_and_syncs_lists():
    policy = load_policy(ROOT / "config" / "example_policy.yaml")
    patient = policy.get_table("PATIENT")
    assert patient.column_classifications
    assert patient.column_classifications["PatientFirstName"].safe_harbor == 1
    assert patient.column_classifications["Zip"].safe_harbor == 2
    assert patient.column_classifications["State"].action == "allow_state"
    assert "PatientFirstName" in patient.direct_identifiers
    assert "State" in patient.groupable_columns
    assert "DateOfBirth" in patient.date_columns
    appointment = policy.get_table("APPOINTMENT")
    assert "PatientId" in appointment.entity_id_columns
    assert "DurationMinutes" in appointment.measure_columns


def test_legacy_minimal_policy_still_loads_and_derives_classifications():
    policy = load_policy(ROOT / "backend" / "tests" / "fixtures" / "custom_policy.yaml")
    table = policy.get_table("VisitLedger")
    assert table.column_classifications["MemberName"].status == "approved"
    assert table.column_classifications["MemberName"].source == "human"
    assert "MemberName" in table.direct_identifiers
    assert "ServiceDay" in table.date_columns
    assert table.entity_id_columns["MemberKey"] == "MEM"


def test_needs_review_column_fails_closed_until_approved(policy):
    table = policy.get_table("APPOINTMENT")
    table.column_classifications["Status"].status = "needs_review"
    from privacy_gateway.policy.classification import sync_lists_from_classifications

    sync_lists_from_classifications(table)
    guard = SqlGuard(policy)
    with pytest.raises(PolicyViolation) as mode1:
        guard.analyze(
            'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
            mode="mode1",
            dialect="postgres",
        )
    assert "needs_review" in mode1.value.reason
    with pytest.raises(PolicyViolation) as mode2:
        guard.analyze(
            'SELECT "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
            mode="mode2",
            dialect="postgres",
        )
    assert "Safe Harbor classification" in mode2.value.reason

    table.column_classifications["Status"].status = "approved"
    sync_lists_from_classifications(table)
    allowed = guard.analyze(
        'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
        mode="mode1",
        dialect="postgres",
    )
    assert allowed.decision == "rewritten"


def test_legacy_yaml_round_trip_without_classifications(tmp_path):
    source = yaml.safe_load((ROOT / "backend" / "tests" / "fixtures" / "custom_policy.yaml").read_text())
    path = tmp_path / "legacy.yaml"
    path.write_text(yaml.safe_dump(source))
    policy = load_policy(path)
    assert policy.get_table("VisitLedger").column_classifications["VisitStatus"].action == "allow_group"
