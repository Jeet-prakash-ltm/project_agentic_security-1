"""Managed-identity token acquisition for Graph and Azure Resource Manager.

On Azure App Service / Functions (Linux) the managed identity is exposed
through the ``IDENTITY_ENDPOINT`` + ``IDENTITY_HEADER`` environment variables,
*not* the VM IMDS endpoint (169.254.169.254). This module talks to that endpoint
directly first because it is the only reliable path on the Functions host, then
falls back to ``DefaultAzureCredential`` (local/dev and other hosts) and finally
to the classic IMDS probe.
"""

from __future__ import annotations

import logging
import os
import threading
import time

from services.settings import Settings

try:  # azure-identity is preferred, but a raw endpoint keeps the app lean.
    from azure.identity import DefaultAzureCredential
except Exception:  # pragma: no cover - exercised only when package absent
    DefaultAzureCredential = None

logger = logging.getLogger("zero_trust.auth")

# App Service managed identity api-version.
_IDENTITY_API_VERSION = "2019-08-01"
# Refresh tokens this many seconds before they actually expire.
_REFRESH_SKEW = 120


class _Token:
    __slots__ = ("value", "expires_on")

    def __init__(self, value, expires_on):
        self.value = value
        self.expires_on = expires_on


_credential = None
_lock = threading.Lock()
_cache = {}


def _get_credential():
    global _credential
    if _credential is None:
        with _lock:
            if _credential is None:
                kwargs = {}
                if Settings.MANAGED_IDENTITY_CLIENT_ID:
                    kwargs["managed_identity_client_id"] = (
                        Settings.MANAGED_IDENTITY_CLIENT_ID
                    )
                _credential = DefaultAzureCredential(**kwargs)
    return _credential


def get_token(scope):
    """Return a bearer token for *scope*, cached until shortly before expiry."""

    now = time.time()
    cached = _cache.get(scope)
    if cached and cached.expires_on - _REFRESH_SKEW > now:
        return cached.value

    token = _acquire(scope)
    _cache[scope] = token
    return token.value


def _resource_for(scope):
    """Convert an AAD ``/.default`` scope to the resource identifier MI expects."""

    return scope[:-len("/.default")] if scope.endswith("/.default") else scope


def _acquire(scope):
    resource = _resource_for(scope)

    # 1) Azure App Service / Functions managed identity endpoint.
    endpoint = os.getenv("IDENTITY_ENDPOINT")
    header = os.getenv("IDENTITY_HEADER")
    if endpoint and header:
        try:
            return _app_service_token(endpoint, header, resource)
        except Exception:  # pragma: no cover - depends on hosting environment
            logger.warning("App Service identity endpoint failed; falling back", exc_info=True)

    # 2) DefaultAzureCredential (dev, other managed hosts).
    if DefaultAzureCredential is not None:
        try:
            cred = _get_credential()
            access = cred.get_token(scope)
            return _Token(access.token, access.expires_on)
        except Exception:  # pragma: no cover
            logger.warning("DefaultAzureCredential failed; falling back to IMDS", exc_info=True)

    # 3) Classic VM IMDS probe.
    return _imds_token(resource)


def now_plus(seconds):
    return time.time() + seconds


def _app_service_token(endpoint, header, resource):  # pragma: no cover - host path
    import requests

    params = {"resource": resource, "api-version": _IDENTITY_API_VERSION}
    if Settings.MANAGED_IDENTITY_CLIENT_ID:
        params["client_id"] = Settings.MANAGED_IDENTITY_CLIENT_ID
    response = requests.get(
        endpoint,
        params=params,
        headers={"X-IDENTITY-HEADER": header},
        timeout=10,
    )
    response.raise_for_status()
    data = response.json()
    token = data["access_token"]
    expires_on = data.get("expires_on")
    if expires_on is not None:
        try:
            expires_on = int(expires_on)
        except (TypeError, ValueError):
            expires_on = now_plus(int(data.get("expires_in", 3000)))
    else:
        expires_on = now_plus(int(data.get("expires_in", 3000)))
    return _Token(token, expires_on)


def _imds_token(resource):  # pragma: no cover - fallback path
    import requests

    params = {"api-version": "2018-02-01", "resource": resource}
    if Settings.MANAGED_IDENTITY_CLIENT_ID:
        params["client_id"] = Settings.MANAGED_IDENTITY_CLIENT_ID
    response = requests.get(
        "http://169.254.169.254/metadata/identity/oauth2/token",
        params=params,
        headers={"Metadata": "true"},
        timeout=10,
    )
    response.raise_for_status()
    return response.json()["access_token"]
