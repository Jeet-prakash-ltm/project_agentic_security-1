"""Managed firewall inventory with a live TCP probe for the current status.

``status`` in the API is the current live/down result of probing the stored
management IP on the configured ports (443 then 22) *now*, not the historical
value persisted in ``managed_firewalls.status``. ``stored_status`` exposes that
historical value separately.
"""

from __future__ import annotations

import socket
import time

from services import db
from services.settings import Settings
from services.util import clean, paginate

FIREWALL_COLUMNS = """
    id, device_name, device_type, host_name, host_ip, vendor, port, username,
    clone_of, status, last_checked, created
"""


def _probe(host_ip):
    if not host_ip:
        return False
    for port in Settings.FIREWALL_PROBE_PORTS:
        try:
            with socket.create_connection((host_ip, port), timeout=Settings.TCP_TIMEOUT):
                return True
        except OSError:
            continue
    return False


def _decorate(row):
    checked_at = time.time()
    live = _probe(row.get("host_ip"))
    row = dict(row)
    row["stored_status"] = row.get("status")
    row["status"] = "live" if live else "down"
    row["live"] = live
    row["checked_at"] = checked_at
    row["status_source"] = "live_probe"
    row["port"] = row.get("port") or (Settings.FIREWALL_PROBE_PORTS[0] if Settings.FIREWALL_PROBE_PORTS else None)
    return row


def _filters(filters):
    clauses = []
    params = {}
    if clean(filters.get("device_name")):
        clauses.append("device_name = %(device_name)s")
        params["device_name"] = clean(filters.get("device_name"))
    if clean(filters.get("host_ip")):
        clauses.append("host_ip = %(host_ip)s")
        params["host_ip"] = clean(filters.get("host_ip"))
    if clean(filters.get("firewall_id")):
        clauses.append("id = %(firewall_id)s")
        params["firewall_id"] = clean(filters.get("firewall_id"))
    return clauses, params


def inventory(filters=None):
    filters = filters or {}
    limit, offset = paginate(filters)
    clauses, params = _filters(filters)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params = dict(params)
    params["limit"] = limit
    params["offset"] = offset
    sql = (
        "SELECT " + FIREWALL_COLUMNS + " FROM managed_firewalls" + where
        + " ORDER BY created NULLS LAST, id LIMIT %(limit)s OFFSET %(offset)s"
    )
    rows = db.query(sql, params)
    decorated = [_decorate(r) for r in rows]
    single = len(decorated) == 1 and (
        filters.get("device_name") or filters.get("host_ip") or filters.get("firewall_id")
    )
    return {
        "status": "success",
        "firewall": decorated[0] if (single and decorated) else None,
        "firewalls": decorated,
    }


# Aliases requested by the contract: /api/firewalls/status shares the shape.
def status(filters=None):
    return inventory(filters)
