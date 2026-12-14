"""Queries for jobs, reports, activity, conversations, insights, agents,
tenants, users and automation jobs. All reads are parameterized; secrets
(password hashes, API keys) are never selected.
"""

from __future__ import annotations

from services import db
from services.util import clean, paginate


# ---------------------------------------------------------------- jobs -------
def security_jobs(filters=None):
    filters = filters or {}
    job_id = clean(filters.get("job_id"))
    if job_id:
        job = security_job(job_id)
        return job
    limit, offset = paginate(filters)
    clauses = []
    params = {"limit": limit, "offset": offset}
    for key in ("user_id", "status", "security_domain", "operation"):
        value = clean(filters.get(key))
        if value:
            clauses.append(f"{key} = %({key})s")
            params[key] = value
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        """
        SELECT job_id, user_id, status, security_domain, operation, created_at
        FROM security_jobs
        """
        + where
        + " ORDER BY created_at DESC NULLS LAST LIMIT %(limit)s OFFSET %(offset)s"
    )
    rows = db.query(sql, params)
    for row in rows:
        row.setdefault("operations", [])
    return rows


def security_job(job_id):
    row = db.query(
        """
        SELECT job_id, user_id, status, security_domain, operation, created_at
        FROM security_jobs WHERE job_id = %(job_id)s LIMIT 1
        """,
        {"job_id": job_id},
        one=True,
    )
    if row is None:
        return None
    ops = db.query(
        """
        SELECT sequence, source_sheet, source_row, category, action, object_name,
               status, result, error_code, error_message
        FROM security_job_operations WHERE job_id = %(job_id)s ORDER BY sequence
        """,
        {"job_id": job_id},
    )
    row["operations"] = ops
    return row


# ------------------------------------------------------------- reports -------
def reports(filters=None):
    filters = filters or {}
    limit, offset = paginate(filters)
    params = {"limit": limit, "offset": offset}
    clauses = []
    if clean(filters.get("user_id")):
        clauses.append("user_id = %(user_id)s")
        params["user_id"] = clean(filters.get("user_id"))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        """
        SELECT id, name, type, generated_by, ts, status, size, download_url,
               user_id, firewall, assessment_id, job_id, security_domain,
               storage_reference
        FROM reports_history
        """
        + where
        + " ORDER BY ts DESC NULLS LAST LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


# ------------------------------------------------------------ activity -------
def agent_activity(filters=None):
    filters = filters or {}
    limit, offset = paginate(filters)
    params = {"limit": limit, "offset": offset}
    clauses = []
    for key in ("agent_id", "run_id", "activity"):
        value = clean(filters.get(key))
        if value:
            clauses.append(f"{key} = %({key})s")
            params[key] = value
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        """
        SELECT id, agent_id, run_id, activity, function_name, status, message,
               ts, meta
        FROM agent_activity_logs
        """
        + where
        + " ORDER BY ts DESC NULLS LAST LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


# ------------------------------------------------------- conversations -------
def conversations(filters=None):
    filters = filters or {}
    limit, offset = paginate(filters)
    params = {"limit": limit, "offset": offset}
    clauses = []
    if clean(filters.get("user_id")):
        clauses.append("c.user_id = %(user_id)s")
        params["user_id"] = clean(filters.get("user_id"))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        """
        SELECT c.id, c.user_id, c.title, c.created, c.updated,
               COALESCE(m.cnt, 0) AS message_count
        FROM conversations c
        LEFT JOIN (
            SELECT conversation_id, count(*) AS cnt FROM messages GROUP BY conversation_id
        ) m ON m.conversation_id = c.id
        """
        + where
        + " ORDER BY c.updated DESC NULLS LAST LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def conversation(conversation_id):
    return db.query(
        """
        SELECT c.id, c.user_id, c.title, c.created, c.updated,
               COALESCE(m.cnt, 0) AS message_count
        FROM conversations c
        LEFT JOIN (
            SELECT conversation_id, count(*) AS cnt FROM messages GROUP BY conversation_id
        ) m ON m.conversation_id = c.id
        WHERE c.id = %(id)s LIMIT 1
        """,
        {"id": conversation_id},
        one=True,
    )


def conversation_messages(conversation_id, filters=None):
    if conversation(conversation_id) is None:
        return None
    limit, offset = paginate(filters)
    return db.query(
        """
        SELECT id, conversation_id, role, content, tool, ts, meta
        FROM messages WHERE conversation_id = %(id)s
        ORDER BY ts NULLS LAST, id LIMIT %(limit)s OFFSET %(offset)s
        """,
        {"id": conversation_id, "limit": limit, "offset": offset},
    )


# -------------------------------------------------------------- insights -----
def insights(filters=None):
    filters = filters or {}
    limit, offset = paginate(filters)
    params = {"limit": limit, "offset": offset}
    clauses = []
    for key in ("user_id", "agent_id"):
        value = clean(filters.get(key))
        if value:
            clauses.append(f"{key} = %({key})s")
            params[key] = value
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        """
        SELECT id, user_id, agent_id, agent_name, agent_type, model, data
        FROM insights
        """
        + where
        + " ORDER BY id LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def insight(insight_id):
    return db.query(
        """
        SELECT id, user_id, agent_id, agent_name, agent_type, model, data
        FROM insights WHERE id = %(id)s LIMIT 1
        """,
        {"id": insight_id},
        one=True,
    )


# ---------------------------------------------------------------- agents -----
def agents(filters=None):
    limit, offset = paginate(filters)
    return db.query(
        """
        SELECT id, name, type, model, agent_endpoint, connected, created_at, agent_id
        FROM agents ORDER BY id LIMIT %(limit)s OFFSET %(offset)s
        """,
        {"limit": limit, "offset": offset},
    )


def agent(agent_id):
    return db.query(
        """
        SELECT id, name, type, model, agent_endpoint, connected, created_at, agent_id
        FROM agents WHERE id = %(id)s OR agent_id = %(id)s LIMIT 1
        """,
        {"id": agent_id},
        one=True,
    )


# --------------------------------------------------------------- tenants -----
def tenants(filters=None):
    filters = filters or {}
    limit, offset = paginate(filters)
    params = {"limit": limit, "offset": offset}
    clauses = []
    if clean(filters.get("status")):
        clauses.append("status = %(status)s")
        params["status"] = clean(filters.get("status"))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        """
        SELECT id, tenant_name, tenant_id, cloud_provider, primary_domain, status, created
        FROM cloud_tenants
        """
        + where
        + " ORDER BY id LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def tenant(tenant_id):
    return db.query(
        """
        SELECT id, tenant_name, tenant_id, cloud_provider, primary_domain, status, created
        FROM cloud_tenants WHERE CAST(id AS text) = %(id)s OR tenant_id = %(id)s LIMIT 1
        """,
        {"id": tenant_id},
        one=True,
    )


# ----------------------------------------------------------------- users -----
def users(filters=None):
    filters = filters or {}
    limit, offset = paginate(filters)
    params = {"limit": limit, "offset": offset}
    clauses = []
    for key in ("status", "role"):
        value = clean(filters.get(key))
        if value:
            clauses.append(f"{key} = %({key})s")
            params[key] = value
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        "SELECT id, name, email, role, status, created FROM users"
        + where
        + " ORDER BY created DESC NULLS LAST, id LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def user(user_id):
    return db.query(
        "SELECT id, name, email, role, status, created FROM users"
        " WHERE id = %(id)s OR email = %(id)s LIMIT 1",
        {"id": user_id},
        one=True,
    )


# ---------------------------------------------------------- firewall jobs ----
def firewall_jobs(filters=None):
    filters = filters or {}
    task_id = clean(filters.get("task_id"))
    if task_id:
        return firewall_job(task_id)
    limit, offset = paginate(filters)
    params = {"limit": limit, "offset": offset}
    clauses = []
    for key in ("user_id", "status", "firewall_host"):
        value = clean(filters.get(key))
        if value:
            clauses.append(f"{key} = %({key})s")
            params[key] = value
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        """
        SELECT task_id, user_id, session_id, firewall_host, device_group, operation,
               panos_job_id, status, requested_payload, result, error_message,
               approval_status, created_at, started_at, completed_at, updated_at
        FROM firewall_jobs
        """
        + where
        + " ORDER BY created_at DESC NULLS LAST LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def firewall_job(task_id):
    return db.query(
        """
        SELECT task_id, user_id, session_id, firewall_host, device_group, operation,
               panos_job_id, status, requested_payload, result, error_message,
               approval_status, created_at, started_at, completed_at, updated_at
        FROM firewall_jobs WHERE task_id = %(id)s LIMIT 1
        """,
        {"id": task_id},
        one=True,
    )


# --------------------------------------------------------- automation jobs ---
def automation_jobs(filters=None):
    filters = filters or {}
    job_id = clean(filters.get("job_id"))
    if job_id:
        return automation_job(job_id)
    limit, offset = paginate(filters)
    params = {"limit": limit, "offset": offset}
    clauses = []
    for key in ("user_id", "status", "firewall_name"):
        value = clean(filters.get(key))
        if value:
            clauses.append(f"{key} = %({key})s")
            params[key] = value
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        """
        SELECT id, user_id, firewall_name, security_domain, workbook_name, actions,
               playbooks, sheets, status, created, operations
        FROM automation_jobs
        """
        + where
        + " ORDER BY created DESC NULLS LAST LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def automation_job(job_id):
    return db.query(
        """
        SELECT id, user_id, firewall_name, security_domain, workbook_name, actions,
               playbooks, sheets, status, created, operations
        FROM automation_jobs WHERE CAST(id AS text) = %(id)s LIMIT 1
        """,
        {"id": job_id},
        one=True,
    )
