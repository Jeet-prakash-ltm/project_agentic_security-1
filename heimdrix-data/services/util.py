"""Shared helpers for request parsing and pagination."""

from __future__ import annotations

from services.settings import Settings


def clamp_limit(value, default=None):
    try:
        limit = int(value)
    except (TypeError, ValueError):
        limit = default if default is not None else Settings.DEFAULT_LIMIT
    if limit < 1:
        limit = 1
    if limit > Settings.MAX_LIMIT:
        limit = Settings.MAX_LIMIT
    return limit


def clamp_offset(value):
    try:
        offset = int(value)
    except (TypeError, ValueError):
        offset = 0
    return max(0, offset)


def paginate(params):
    limit = clamp_limit((params or {}).get("limit"))
    offset = clamp_offset((params or {}).get("offset"))
    return limit, offset


def truthy(value):
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes", "on", "all")


def clean(value):
    """Trim and drop empty strings / None so they never become query filters."""

    if value is None:
        return None
    text = str(value).strip()
    return text or None
