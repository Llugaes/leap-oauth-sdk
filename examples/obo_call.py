"""Exchange an employee credential and call the example delegated API."""

import os
from getpass import getpass

import httpx

from leap_oauth_sdk import delegated_token
from leap_oauth_sdk.obo import legacy_call as call

__all__ = ["call", "report"]


def report(subject_token: str) -> dict[str, str]:
    target = os.environ["APP_ORIGIN"] + "/obo"
    token = delegated_token("reports", subject_token=subject_token, target=target)
    response = httpx.get(target, headers={"Authorization": f"Bearer {token}"}, timeout=10)
    response.raise_for_status()
    return response.json()


if __name__ == "__main__":
    print(report(getpass("Source employee token: ")))
