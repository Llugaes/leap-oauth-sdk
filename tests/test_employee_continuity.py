"""Employee names are usable across configured sources only after verification."""

import json

import pytest

from leap_oauth_sdk import (
    CompanyAccount,
    ConfigurationError,
    Forbidden,
    User,
    company_account,
    company_role_key,
    company_scope,
    employee_account,
    employee_subject,
)
from leap_oauth_sdk.testing import employee_trust

NATIVE = "https://issuer.example/feishu/tenant"
SECOND = "https://directory.example"
TRUSTED = (NATIVE, SECOND)
LEGACY = User(NATIVE, "feishu:user_id:101", username="same.name")
PORTABLE = User(SECOND, "same.name", username="same.name")


def test_explicit_scope_and_exact_identity(monkeypatch):
    monkeypatch.delenv("LEAP_EMPLOYEE_TRUST", raising=False)
    assert company_account(LEGACY) is None
    assert company_account(PORTABLE) is None
    assert employee_subject(LEGACY) == "feishu:user_id:101"
    assert employee_account(LEGACY) == "same.name"
    with employee_trust("group", TRUSTED):
        expected = CompanyAccount("group", "same.name", 0)
        assert company_account(LEGACY) == company_account(PORTABLE) == expected
        assert expected.access_key == "same.name"
        assert company_scope(SECOND) == "group"
        assert company_scope(SECOND + "/elsewhere") is None
        with pytest.raises(Forbidden):
            company_account(User(SECOND + "/elsewhere", "same.name", username="same.name"))
        assert company_account(User(NATIVE, LEGACY.account, email="same.name@example.org")) is None
        for value in ("Same.Name", "name@example.org", "alice:1", "a..b", "a " * 34 + "x"):
            with pytest.raises(Forbidden):
                company_account(User(SECOND, value, username=value))
        with pytest.raises(TypeError):
            company_account({"username": "same.name"})
    assert company_scope(NATIVE) is None


def test_exit_rehire_and_legacy_ticket():
    old = CompanyAccount("group", "same.name", 0)
    with employee_trust(
        "group", TRUSTED, blocked=["same.name"], blocked_subjects=[(NATIVE, LEGACY.account)]
    ):
        for user in (LEGACY, PORTABLE, User(NATIVE, LEGACY.account)):
            with pytest.raises(Forbidden):
                company_account(user)
    with employee_trust("group", TRUSTED, generations={"same.name": 1}):
        new = company_account(PORTABLE)
        assert new == company_account(LEGACY)
        assert new.username == old.username
        assert new.access_key != old.access_key
        assert company_role_key(old) != company_role_key(new)
        assert company_role_key(old) != company_role_key(CompanyAccount("else", old.username))


def test_unverified_configuration_cannot_enable_cross_source(monkeypatch):
    for raw in ("", "null", json.dumps({"scope": "company", "authorities": list(TRUSTED)})):
        monkeypatch.setenv("LEAP_EMPLOYEE_TRUST", raw)
        with pytest.raises(ConfigurationError):
            company_account(PORTABLE)


def test_plan_by_username_without_email_or_authority_fallback():
    from dataclasses import replace

    from leap_oauth_sdk import Candidate
    from leap_oauth_sdk.account_migration import plan_company_migration

    def match(*after, source=LEGACY):
        (item,) = plan_company_migration(
            [source.account],
            before=[Candidate(source, "active")],
            after=after,
            old_authority=NATIVE,
            new_authority=SECOND,
        )
        return item

    target = Candidate(PORTABLE, "active")
    with pytest.raises(ValueError):
        match(target)
    with employee_trust("group", TRUSTED):
        row = match(target, source=replace(LEGACY, email="legacy@example.com"))
        assert row.status == "matched"
        assert row.replacement_role_key == company_role_key(company_account(PORTABLE))
        assert match(target, source=replace(LEGACY, username=None)).status == "unverified_username"
        assert match(target, replace(target, status="inactive")).status == "ambiguous"
        assert match(replace(target, status="inactive")).status == "inactive"
        assert match(replace(target, user=replace(PORTABLE, username="other"))).status == "missing"
    with employee_trust("group", TRUSTED, generations={"same.name": 1}):
        assert match(target).status == "inactive"
