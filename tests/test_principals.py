import pytest

from leap_oauth_sdk import (
    PickerResult,
    PrincipalCandidate,
    PrincipalSelectionError,
    PrincipalStatus,
)


def test_principal_selection_models_remain_available():
    candidate = PrincipalCandidate.from_dict(
        {"source": "principal", "key": " account ", "subject_id": "person"}
    )
    assert candidate.key == "account"
    assert PrincipalCandidate.from_dict(candidate.to_dict()) == candidate
    assert PickerResult("name", (candidate,)).candidates == (candidate,)
    assert PrincipalStatus("person", "verified-person", "active", True).effective_subject_id == (
        "verified-person"
    )
    assert PrincipalStatus("person", None, "active", True).effective_subject_id == "person"


def test_untrusted_picker_source_is_rejected():
    with pytest.raises(PrincipalSelectionError) as denied:
        PrincipalCandidate.from_dict({"source": "other"})
    assert denied.value.to_dict()["rejected"] == {"?": "candidate_source_invalid"}
