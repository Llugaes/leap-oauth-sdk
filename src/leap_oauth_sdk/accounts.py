"""Business account keys for already verified employees in one authority."""

from .directory import Candidate, GrantTarget
from .employee import User, VerifiedEmployee, validate_key
from .keystone.identity import KeystoneUser
from .native import DirectoryPerson, GrantPerson, NativeIdentity


def employee_aliases(value: object) -> tuple[str, ...]:
    """Return the primary username then the exact historical account, without duplicates.

    Keep these keys within the verifier's authority. Raw claims, display profiles
    and arbitrary objects carrying a username are not authentication evidence.
    """
    # These modules also use the role resolver, which imports this helper.
    from .client_auth import ClientIdentity
    from .facade import EmployeeActor
    from .resource import DelegatedActor, EntitlementProbe

    if isinstance(value, Candidate | VerifiedEmployee | EmployeeActor | DelegatedActor):
        value = value.user
    if isinstance(value, KeystoneUser):
        return (validate_key(value.username, "username"),)
    if isinstance(value, User | GrantTarget):
        account, username = value.account, value.username
    elif isinstance(value, NativeIdentity | DirectoryPerson | GrantPerson):
        account, username = value.person_key, value.username
    elif isinstance(value, ClientIdentity | EntitlementProbe):
        account, username = value.subject_id, value.username
    else:
        raise TypeError("Expected an SDK employee identity or directory result")
    validate_key(account, "account")
    if username is None or username == account:
        return (account,)
    return validate_key(username, "username"), account


def employee_account(value: object) -> str:
    """Return the preferred account for this proof. It can change on renewal."""
    return employee_aliases(value)[0]


def employee_subject(value: object) -> str:
    """Return the provider's original employee key, independent of optional aliases.

    Scope stored values by the verified authority (issuer and tenant). This key
    identifies a task owner across renewals. It does not grant current access.
    """
    return employee_aliases(value)[-1]
