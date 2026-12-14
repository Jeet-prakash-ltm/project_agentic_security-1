"""Thin HTTP client for Microsoft Graph and Azure Resource Manager."""

from __future__ import annotations

import json

import requests

from services.auth import get_token
from services.settings import Settings

GRAPH = "https://graph.microsoft.com"
ARM = "https://management.azure.com"


class ApiError(RuntimeError):
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def _get(url, scope, params=None, headers=None):
    token = get_token(scope)
    hdrs = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    resp = requests.get(
        url, params=params, headers=hdrs, timeout=Settings.REQUEST_TIMEOUT
    )
    if resp.status_code >= 400:
        raise ApiError(
            "{0} {1}: {2}".format(_label(url), resp.status_code, resp.text[:300]),
            resp.status_code,
        )
    try:
        return resp.json()
    except ValueError:
        return {}


def _label(url):
    if url.startswith(GRAPH):
        host = "Graph"
    elif url.startswith(ARM):
        host = "ARM"
    else:
        host = "HTTP"
    return host


def graph_get(path, params=None, beta=False):
    base = GRAPH + ("/beta" if beta else "/v1.0")
    return _get(base + path, Settings.GRAPH_SCOPE, params=params)


def arm_get(path, params=None):
    """GET an ARM path. ``path`` already includes api-version query when needed."""

    url = ARM + path
    return _get(url, Settings.ARM_SCOPE, params=params)


def _strip_page_params(params):
    if not params:
        return params
    return {k: v for k, v in params.items() if k.lower() not in ("$top", "top")}


def graph_fetch(path, params=None, beta=False):
    """Follow ``@odata.nextLink`` pagination and return the concatenated ``value``.

    Some Graph collections (e.g. ``/directoryRoles``) reject custom page sizes.
    When the service answers 400/``Request_UnsupportedQuery`` we transparently
    retry once without ``$top`` so the collector still succeeds.
    """

    base = GRAPH + ("/beta" if beta else "/v1.0")
    url = base + path
    items = []
    while url:
        try:
            data = _get(url, Settings.GRAPH_SCOPE, params=params)
        except ApiError as exc:
            if params and exc.status_code == 400 and "page size" in str(exc).lower():
                params = _strip_page_params(params)
                data = _get(url, Settings.GRAPH_SCOPE, params=params)
            else:
                raise
        params = None
        chunk = data.get("value")
        if isinstance(chunk, list):
            items.extend(chunk)
        else:
            return data
        url = data.get("@odata.nextLink")
        if len(items) > 5000:
            break
    return items


def arm_fetch(path, params=None):
    """Follow ``nextLink`` pagination for ARM list endpoints."""

    url = ARM + path
    items = []
    while url:
        data = _get(url, Settings.ARM_SCOPE, params=params)
        params = None
        chunk = data.get("value")
        if isinstance(chunk, list):
            items.extend(chunk)
        else:
            return data
        url = data.get("nextLink")
        if len(items) > 20000:
            break
    return items


def graph_try(path, params=None, beta=False):
    """Return ``(data, None)`` or ``(None, ApiError)`` instead of raising."""

    try:
        return graph_get(path, params=params, beta=beta), None
    except ApiError as exc:
        return None, exc


def arm_try(path, params=None):
    try:
        return arm_get(path, params=params), None
    except ApiError as exc:
        return None, exc


def dumps(value):
    return json.dumps(value, default=str)
