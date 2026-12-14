"""Heimdrix Data Function App.

Read-only, parameterized queries against the LTM Security PostgreSQL database.
Callers never pass SQL. Missing ids return 404. Secrets (password hashes, API
keys, tenant secrets) are never returned. Function-key protected.

Routes are defined in ``openapi/heimdrix-data-openapi.json`` and implemented
here.
"""

from __future__ import annotations

import json
import logging

import azure.functions as func

from services import assessments, firewalls, records, schema
from services import db
from services.util import clean

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)

logger = logging.getLogger("heimdrix.data")


# --------------------------------------------------------------- helpers -----
def _ok(payload, status=200):
    return func.HttpResponse(
        json.dumps(payload, default=str),
        status_code=status,
        mimetype="application/json",
    )


def _err(message, status=400):
    return _ok({"status": "error", "message": message}, status)


def _body(req):
    try:
        data = req.get_json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _arg(req, params, name):
    value = params.get(name)
    if value is None:
        value = req.params.get(name)
    return value


def _split(filters, *names):
    """Build a dict from query params + body for the given names."""

    return {name: filters.get(name) for name in names}


# --------------------------------------------------------------- health ------
@app.route(route="health", methods=["GET"])
def health(req: func.HttpRequest) -> func.HttpResponse:
    try:
        db.ping()
        database = "connected"
    except Exception:
        logger.exception("health check failed")
        return _ok({"status": "error", "service": "heimdrix-data", "database": "unavailable"}, 503)
    return _ok({"status": "success", "service": "heimdrix-data", "database": database})


# -------------------------------------------------------------- schema -------
@app.route(route="schema/status", methods=["GET"])
def schema_status(req: func.HttpRequest) -> func.HttpResponse:
    try:
        return _ok(schema.table_status())
    except Exception as exc:
        logger.exception("schema status failed")
        return _ok({"status": "error", "message": str(exc)}, 503)


@app.route(route="schema/bootstrap", methods=["POST"])
def schema_bootstrap(req: func.HttpRequest) -> func.HttpResponse:
    try:
        return _ok(schema.bootstrap())
    except Exception as exc:
        logger.exception("schema bootstrap failed")
        return _ok({"status": "error", "message": str(exc)}, 502)


# --------------------------------------------------------- assessments ------
@app.route(route="assessments/latest", methods=["POST"])
def assessments_latest_post(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    row = assessments.latest(_split(body, "security_domain", "assessment_type", "firewall_id", "tenant_id"))
    return _ok({"status": "success", "assessment": row}, 200 if row else 200)


@app.route(route="assessments/latest", methods=["GET"])
def assessments_latest_get(req: func.HttpRequest) -> func.HttpResponse:
    filters = {
        "security_domain": req.params.get("security_domain"),
        "assessment_type": req.params.get("assessment_type"),
        "firewall_id": req.params.get("firewall_id"),
        "tenant_id": req.params.get("tenant_id"),
    }
    row = assessments.latest(filters)
    return _ok({"status": "success", "assessment": row})


@app.route(route="assessments/history", methods=["POST"])
def assessments_history(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    rows = assessments.history(
        _split(body, "security_domain", "assessment_type", "firewall_id", "tenant_id", "limit", "offset")
    )
    return _ok({"status": "success", "assessments": rows})


@app.route(route="assessments/{assessment_id}", methods=["GET"])
def assessment_by_id(req: func.HttpRequest) -> func.HttpResponse:
    assessment_id = req.route_params.get("assessment_id", "")
    if assessment_id in ("latest",):
        return assessments_latest_get(req)
    if assessment_id == "history":
        return _ok({"status": "success", "assessments": assessments.history({"limit": req.params.get("limit"), "offset": req.params.get("offset")})})
    row = assessments.by_id(assessment_id)
    if row is None:
        return _err("Assessment not found.", 404)
    return _ok({"status": "success", "assessment": row})


@app.route(route="assessments/{assessment_id}/findings", methods=["POST"])
def assessment_findings_for_id(req: func.HttpRequest) -> func.HttpResponse:
    assessment_id = req.route_params.get("assessment_id", "")
    if assessments.by_id(assessment_id) is None:
        return _err("Assessment not found.", 404)
    body = _body(req)
    rows = assessments.findings_for(assessment_id, _split(body, "pillar", "severity", "status", "limit", "offset"))
    return _ok({"status": "success", "findings": rows})


@app.route(route="findings", methods=["POST"])
def findings_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    rows = assessments.all_findings(
        _split(body, "assessment_id", "security_domain", "pillar", "severity", "status", "limit", "offset")
    )
    return _ok({"status": "success", "findings": rows})


@app.route(route="assessments/{assessment_id}/evidence", methods=["POST"])
def assessment_evidence_post(req: func.HttpRequest) -> func.HttpResponse:
    assessment_id = req.route_params.get("assessment_id", "")
    if assessments.by_id(assessment_id) is None:
        return _err("Assessment not found.", 404)
    rows = assessments.evidence_for(assessment_id, {"limit": 200, "offset": 0})
    return _ok({"status": "success", "evidence": rows})


@app.route(route="assessments/{assessment_id}/evidence", methods=["GET"])
def assessment_evidence_get(req: func.HttpRequest) -> func.HttpResponse:
    assessment_id = req.route_params.get("assessment_id", "")
    if assessments.by_id(assessment_id) is None:
        return _err("Assessment not found.", 404)
    filters = {
        "pillar": req.params.get("pillar"),
        "collector": req.params.get("collector"),
        "limit": req.params.get("limit"),
        "offset": req.params.get("offset"),
    }
    rows = assessments.evidence_for(assessment_id, filters)
    return _ok({"status": "success", "evidence": rows})


@app.route(route="zero-trust/pillar", methods=["POST"])
def zero_trust_pillar(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    assessment_id = clean(body.get("assessment_id"))
    pillar = clean(body.get("pillar"))
    if not assessment_id or not pillar:
        return _err("assessment_id and pillar are required.", 400)
    result = assessments.zero_trust_pillar(assessment_id, pillar, body.get("limit"))
    if result is None:
        return _err("Assessment not found.", 404)
    assessment, findings, evidence = result
    return _ok(
        {
            "status": "success",
            "assessment": assessment,
            "pillar": pillar,
            "findings": findings,
            "evidence": evidence,
        }
    )


# ----------------------------------------------------------- firewalls -------
@app.route(route="firewalls", methods=["GET"])
def firewalls_get(req: func.HttpRequest) -> func.HttpResponse:
    filters = {
        "device_name": req.params.get("device_name"),
        "host_ip": req.params.get("host_ip"),
        "firewall_id": req.params.get("firewall_id"),
        "limit": req.params.get("limit"),
        "offset": req.params.get("offset"),
    }
    return _ok(firewalls.inventory(filters))


@app.route(route="firewalls", methods=["POST"])
def firewalls_post(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    return _ok(firewalls.inventory(_split(body, "device_name", "host_ip", "firewall_id", "limit", "offset")))


@app.route(route="firewalls/status", methods=["GET"])
def firewalls_status_get(req: func.HttpRequest) -> func.HttpResponse:
    filters = {
        "device_name": req.params.get("device_name"),
        "host_ip": req.params.get("host_ip"),
        "firewall_id": req.params.get("firewall_id"),
    }
    return _ok(firewalls.status(filters))


@app.route(route="firewalls/status", methods=["POST"])
def firewalls_status_post(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    return _ok(firewalls.status(_split(body, "device_name", "host_ip", "firewall_id")))


# ---------------------------------------------------------------- jobs -------
@app.route(route="jobs", methods=["POST"])
def jobs_post(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    result = records.security_jobs(
        _split(body, "user_id", "status", "security_domain", "operation", "job_id", "limit", "offset")
    )
    if result is None:
        return _err("Security job not found.", 404)
    return _ok(result)


@app.route(route="jobs/{job_id}", methods=["GET"])
def job_by_id(req: func.HttpRequest) -> func.HttpResponse:
    row = records.security_job(req.route_params.get("job_id", ""))
    if row is None:
        return _err("Security job not found.", 404)
    # With operations the canonical shape is a SecurityJob object.
    return _ok(row)


# ------------------------------------------------------------- reports -------
@app.route(route="reports", methods=["POST"])
def reports_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    return _ok(records.reports(_split(body, "user_id", "limit", "offset")))


# ------------------------------------------------------------ activity -------
@app.route(route="activity", methods=["POST"])
def activity_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    return _ok(records.agent_activity(_split(body, "agent_id", "run_id", "activity", "limit", "offset")))


# ------------------------------------------------------- conversations -------
@app.route(route="conversations", methods=["POST"])
def conversations_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    return _ok(records.conversations(_split(body, "user_id", "limit", "offset")))


@app.route(route="conversations/{conversation_id}", methods=["GET"])
def conversation_by_id(req: func.HttpRequest) -> func.HttpResponse:
    row = records.conversation(req.route_params.get("conversation_id", ""))
    if row is None:
        return _err("Conversation not found.", 404)
    return _ok(row)


@app.route(route="conversations/{conversation_id}/messages", methods=["GET"])
def conversation_messages(req: func.HttpRequest) -> func.HttpResponse:
    rows = records.conversation_messages(
        req.route_params.get("conversation_id", ""),
        {"limit": req.params.get("limit"), "offset": req.params.get("offset")},
    )
    if rows is None:
        return _err("Conversation not found.", 404)
    return _ok(rows)


# -------------------------------------------------------------- insights -----
@app.route(route="insights", methods=["POST"])
def insights_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    return _ok(records.insights(_split(body, "user_id", "agent_id", "limit", "offset")))


@app.route(route="insights/{insight_id}", methods=["GET"])
def insight_by_id(req: func.HttpRequest) -> func.HttpResponse:
    row = records.insight(req.route_params.get("insight_id", ""))
    if row is None:
        return _err("Insight not found.", 404)
    return _ok(row)


# ---------------------------------------------------------------- agents -----
@app.route(route="agents", methods=["GET"])
def agents_list(req: func.HttpRequest) -> func.HttpResponse:
    return _ok(records.agents({"limit": req.params.get("limit"), "offset": req.params.get("offset")}))


@app.route(route="agents/{agent_id}", methods=["GET"])
def agent_by_id(req: func.HttpRequest) -> func.HttpResponse:
    row = records.agent(req.route_params.get("agent_id", ""))
    if row is None:
        return _err("Agent not found.", 404)
    return _ok(row)


# --------------------------------------------------------------- tenants -----
@app.route(route="tenants", methods=["POST"])
def tenants_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    return _ok(records.tenants(_split(body, "status", "limit", "offset")))


@app.route(route="tenants/{tenant_id}", methods=["GET"])
def tenant_by_id(req: func.HttpRequest) -> func.HttpResponse:
    row = records.tenant(req.route_params.get("tenant_id", ""))
    if row is None:
        return _err("Tenant not found.", 404)
    return _ok(row)


# ---------------------------------------------------------- firewall jobs ----
@app.route(route="firewall-jobs", methods=["POST"])
def firewall_jobs_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    result = records.firewall_jobs(
        _split(body, "user_id", "status", "firewall_host", "task_id", "limit", "offset")
    )
    if result is None:
        return _err("Firewall job not found.", 404)
    return _ok(result)


@app.route(route="firewall-jobs/{task_id}", methods=["GET"])
def firewall_job_by_id(req: func.HttpRequest) -> func.HttpResponse:
    row = records.firewall_job(req.route_params.get("task_id", ""))
    if row is None:
        return _err("Firewall job not found.", 404)
    return _ok(row)


# --------------------------------------------------------- automation jobs ---
@app.route(route="automation-jobs", methods=["POST"])
def automation_jobs_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    result = records.automation_jobs(
        _split(body, "user_id", "status", "firewall_name", "job_id", "limit", "offset")
    )
    if result is None:
        return _err("Automation job not found.", 404)
    return _ok(result)


@app.route(route="automation-jobs/{job_id}", methods=["GET"])
def automation_job_by_id(req: func.HttpRequest) -> func.HttpResponse:
    row = records.automation_job(req.route_params.get("job_id", ""))
    if row is None:
        return _err("Automation job not found.", 404)
    return _ok(row)


# ----------------------------------------------------------------- users -----
@app.route(route="users", methods=["POST"])
def users_list(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    return _ok(records.users(_split(body, "status", "role", "limit", "offset")))


@app.route(route="users/{user_id}", methods=["GET"])
def user_by_id(req: func.HttpRequest) -> func.HttpResponse:
    row = records.user(req.route_params.get("user_id", ""))
    if row is None:
        return _err("User not found.", 404)
    return _ok(row)
