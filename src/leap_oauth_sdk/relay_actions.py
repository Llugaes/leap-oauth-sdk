"""Shared wire rules for the approval page and requesting application."""

from collections.abc import Mapping

ACTION_REQUEST = "leap-web-action-request+jwt"
APPROVAL = "leap-web-approval+jwt"


def _text(value: object, limit: int) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and value.isprintable()
        and value == value.strip()
    )


def check_labels(
    operation: str, context: Mapping[str, str], fields: Mapping[str, str], mode: str
) -> None:
    if (
        mode not in ("confirm", "deliver", "input")
        or not _text(operation, 100)
        or not isinstance(context, dict)
        or not 1 <= len(context) <= 12
        or not isinstance(fields, dict)
        or len(fields) > 64
        or bool(fields) != (mode == "input")
    ):
        raise ValueError("Invalid confirmation")
    for group in (context, fields):
        if any(not _text(key, 128) or not _text(label, 512) for key, label in group.items()):
            raise ValueError("Invalid confirmation labels")
