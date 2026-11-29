import base64
import os
import re
import tempfile

import azure.functions as func

from connectors.panos_client import PanosClient

from services.settings import Settings
from services.response import (
    success,
    error,
)
from services.validation import (
    ValidationError,
    require_xpath,
    require_cmd
)
from services.audit import audit
from services.xml_json import (
    PanosXmlError,
    agent_payload,
    is_system_info_cmd
)
from workbook.runner import analyze_workbook
from workbook import sheets, workbook


app = func.FunctionApp(
    http_auth_level=func.AuthLevel.FUNCTION
)


def get_body(req):
    try:
        return req.get_json()
    except Exception:
        return {}


def client():
    return PanosClient()


_SECRET_RE = re.compile(
    r"(password|passwd|key|api_key|token)=([^&\s'\"]+)", re.IGNORECASE
)


def redact(text):
    return _SECRET_RE.sub(r"\1=***", str(text))


def fail(ex, status_code=502):
    message = redact(ex)
    if isinstance(ex, (ValidationError, PanosXmlError, ValueError)):
        return error(message, 400)
    return error(message, status_code)


def _truthy(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def live_block():
    """Return a 409 response when the firewall is not reachable."""
    from services.firewall_job_lifecycle import FIREWALL_DOWN_MESSAGE
    from services.firewall_jobs import check_firewall_live

    live, _detail = check_firewall_live()
    if not live:
        return error(FIREWALL_DOWN_MESSAGE, 409)
    return None


def workbook_bytes(req, body):
    encoded = (
        body.get("workbook_base64")
        or body.get("file_base64")
        or body.get("content")
    )
    if encoded:
        try:
            return base64.b64decode(encoded)
        except Exception:
            raise ValueError("workbook_base64 is not valid base64")
    try:
        uploaded = req.files.get("file") or req.files.get("workbook")
    except Exception:
        uploaded = None
    if uploaded is not None:
        return uploaded.read()
    raise ValueError("workbook_base64 is required")


def _row_limit(body):
    value = body.get("row_limit")
    if value in (None, ""):
        return None
    return int(value)


def _write_temp(payload):
    handle, path = tempfile.mkstemp(suffix=".xlsx")
    os.close(handle)
    with open(path, "wb") as handle:
        handle.write(payload)
    return path


@app.route(route="panos/info")
def panos_info(req: func.HttpRequest):
    return success({
        "host_configured": bool(Settings.FW_HOST),
        "port": Settings.FW_PORT,
        "dry_run": Settings.DRY_RUN,
        "verify_tls": Settings.VERIFY_TLS,
        "api_key_configured": bool(Settings.FW_API_KEY)
    })


@app.route(route="panos/categories")
def panos_categories(req: func.HttpRequest):
    return success({
        "categories": sheets.categories(),
        "actions": ["create", "update", "delete"],
    })


@app.route(route="findings/remediation", methods=["GET"])
def findings_remediation(req):
    """Read-only catalog of audit findings and their remediation feasibility."""
    from services.findings_remediation import catalog

    findings = catalog()
    return success({"findings": findings, "count": len(findings)})


@app.route(route="findings/preflight", methods=["POST"])
def findings_preflight(req):
    """Build and validate a finding payload without creating or queueing a job."""
    from services.findings_remediation import (
        FindingError,
        FindingNotFound,
        FindingNotPlannable,
        preflight,
    )

    body = get_body(req)
    params = body.get("params")
    if params is None:
        params = body.get("parameters")
    if params is None:
        params = {}
    try:
        result = preflight(
            body.get("finding_id") or body.get("finding"), params
        )
        return success(result)
    except FindingNotFound as ex:
        return error(str(ex), 404)
    except FindingNotPlannable as ex:
        return error(str(ex), 422, extra={"finding": ex.finding})
    except FindingError as ex:
        return error(str(ex), 400)
    except Exception as ex:
        return fail(ex)


@app.route(route="panos/test_connection")
def test_connection(req):
    try:
        xml = client().test_connection()
        return success(agent_payload(xml, flatten_system=True))
    except Exception as ex:
        return fail(ex)


@app.route(route="panos/config/get")
def config_get(req):
    try:
        body = get_body(req)
        xpath = require_xpath(body)
        xml = client().get(xpath)
        audit(operation="get", xpath=xpath, result="success")
        return success(agent_payload(xml, extra={"action": "get", "xpath": xpath}))
    except Exception as ex:
        return fail(ex)


def _write_via_job_required(operation):
    return error(
        "{0} is not a live write path. Submit the change through "
        "POST /api/firewall/jobs (PrepareFirewallJob) after the user "
        "approves it in chat.".format(
            operation
        ),
        409,
    )


@app.route(route="panos/config/set")
def config_set(req):
    return _write_via_job_required("panos/config/set")


@app.route(route="panos/config/edit")
def config_edit(req):
    return _write_via_job_required("panos/config/edit")


@app.route(route="panos/config/delete")
def config_delete(req):
    return _write_via_job_required("panos/config/delete")


@app.route(route="panos/change", methods=["POST"])
def panos_change(req: func.HttpRequest):
    """Queue one structured change. Chat approval is the only approval gate."""
    from services.firewall_jobs import create_job

    body = get_body(req)
    category = body.get("category") or body.get("type")
    if not category and not body.get("changes"):
        return error("category is required", 400)
    fields_map = (
        body.get("fields")
        or body.get("values")
        or body.get("attributes")
        or {}
    )
    if fields_map and not isinstance(fields_map, dict):
        return error("fields must be an object", 400)
    change = {
        "category": category,
        "action": body.get("action") or "create",
        "name": body.get("name"),
        "fields": fields_map,
        "source_sheet": body.get("source_sheet"),
        "source_row": body.get("source_row"),
    }
    payload = dict(body)
    payload.setdefault("operation", "apply_change")
    payload.setdefault("source_type", body.get("source_type") or "ai_workspace")
    payload["changes"] = body.get("changes") or [change]
    payload["requested_payload"] = body.get("requested_payload") or change
    try:
        job = create_job(_user_id(req, body), payload)
        return success({"job": job, "preview": job.get("execution_plan")})
    except Exception as ex:
        return _job_response(ex)


@app.route(route="panos/commit")
def commit(req):
    return _write_via_job_required("panos/commit")


@app.route(route="panos/workbook/analyze", methods=["POST"])
def panos_analyze_workbook(req: func.HttpRequest):
    """Detect categories and list row actions in an uploaded workbook.

    Performs no firewall changes. Use this to show the user what a workbook will
    do before running it.
    """
    path = None
    try:
        body = get_body(req)
        payload = workbook_bytes(req, body)
        if not payload:
            raise ValueError("workbook_base64 is required")
        path = _write_temp(payload)
        parsed = workbook.read_workbook(path)
        result = analyze_workbook(parsed, row_limit=_row_limit(body))
        return success(result)
    except Exception as ex:
        return fail(ex)
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


@app.route(route="panos/workbook/run", methods=["POST"])
def panos_run_workbook(req: func.HttpRequest):
    """Queue a bulk workbook/changes job. Chat or Hub submit is the approval."""
    from services.firewall_jobs import create_job

    body = get_body(req)
    payload = dict(body)
    payload.setdefault("operation", "apply_bulk")
    payload.setdefault(
        "source_type",
        body.get("source_type") or "automation_hub",
    )
    payload.setdefault(
        "source_name",
        body.get("source_name") or body.get("workbook_name") or "workbook.xlsx",
    )
    workbook_payload = None
    if not payload.get("changes"):
        try:
            workbook_payload = workbook_bytes(req, body)
        except ValueError:
            workbook_payload = None
        if not workbook_payload:
            return error("changes[] or workbook_base64 is required", 400)
    try:
        job = create_job(
            _user_id(req, body),
            payload,
            workbook_bytes=workbook_payload,
        )
        return success({"job": job, "preview": job.get("execution_plan")})
    except Exception as ex:
        return _job_response(ex)


@app.route(route="panos/op")
def op(req):
    try:
        body = get_body(req)
        cmd = require_cmd(body)
        xml = client().op(cmd)
        return success(agent_payload(
            xml,
            extra={"action": "op", "cmd": cmd},
            flatten_system=is_system_info_cmd(cmd)
        ))
    except Exception as ex:
        return fail(ex)


def _user_id(req, body=None):
    value = (
        req.headers.get("x-user-id")
        or (body or {}).get("user_id")
        or req.params.get("user_id")
        or "anonymous"
    )
    return str(value).strip()[:64] or "anonymous"


def _selection_payload(ex):
    extra = {
        "code": getattr(ex, "code", None) or "MISSING_FIREWALL",
        "status": getattr(ex, "code", None) or "MISSING_FIREWALL",
        "selection_required": True,
        "action_required": "select_firewall",
        "firewalls": getattr(ex, "firewalls", None) or [],
        "managed_firewalls": getattr(ex, "firewalls", None) or [],
        "pending_write": getattr(ex, "pending_write", None),
    }
    extra["message"] = redact(ex)
    return extra


def _job_response(ex):
    from services.firewall_jobs import (
        FirewallDownError,
        JobConflict,
        JobNotFound,
        JobValidationError,
    )
    from services.managed_targets import InvalidFirewallError, MissingFirewallError

    message = redact(ex)
    if isinstance(ex, (MissingFirewallError, InvalidFirewallError)):
        extra = _selection_payload(ex)
        extra["status"] = extra.get("code")
        return error(message, 400, extra=extra)
    if isinstance(ex, FirewallDownError):
        return error(message, 409)
    if isinstance(ex, JobNotFound):
        return error(message, 404)
    if isinstance(ex, JobConflict):
        return error(message, 409)
    if isinstance(ex, JobValidationError):
        return error(message, 400)
    return error(message, 502)


@app.route(route="firewall/inventory", methods=["GET"])
def firewall_inventory(req):
    """List managed firewalls for write-target selection."""
    from services.managed_targets import list_managed_firewalls

    try:
        body = get_body(req) or {}
        pending_write = body.get("pending_write") if isinstance(body, dict) else None
        firewalls = list_managed_firewalls()
        return success({
            "status": "SELECT_FIREWALL",
            "code": "MISSING_FIREWALL" if not firewalls else "SELECT_FIREWALL",
            "firewalls": firewalls,
            "pending_write": pending_write,
            "message": (
                "Select a firewall by firewall_id or firewall_name before this write."
            ),
        })
    except Exception as ex:
        return _job_response(ex)


@app.route(route="firewall/preflight")
def firewall_preflight(req):
    from services.firewall_jobs import preflight

    body = get_body(req) if req.method and req.method.upper() == "POST" else {}
    try:
        return success(preflight(
            firewall_host=req.params.get("firewall_host") or body.get("firewall_host"),
            firewall_id=(
                req.params.get("firewall_id")
                or req.params.get("target_asset_id")
                or body.get("firewall_id")
                or body.get("target_asset_id")
            ),
            firewall_name=(
                req.params.get("firewall_name")
                or req.params.get("device_name")
                or body.get("firewall_name")
                or body.get("device_name")
            ),
        ))
    except Exception as ex:
        return _job_response(ex)


@app.route(route="firewall/jobs", methods=["GET"])
def firewall_jobs_list(req):
    from services import job_store

    if not job_store.is_configured():
        return error("DATABASE_URL is not configured.", 503)
    try:
        limit = int(req.params.get("limit") or 100)
    except (TypeError, ValueError):
        limit = 100
    jobs = job_store.list_jobs(
        user_id=_user_id(req),
        status=req.params.get("status"),
        limit=limit,
    )
    return success({"jobs": jobs})


@app.route(route="firewall/jobs", methods=["POST"])
def firewall_jobs_create(req):
    from services.firewall_jobs import create_job

    body = get_body(req)
    workbook_payload = None
    if not body.get("changes") and not (
        isinstance(body.get("requested_payload"), dict)
        and (
            body["requested_payload"].get("xpath")
            or body["requested_payload"].get("category")
            or body["requested_payload"].get("changes")
        )
    ):
        try:
            workbook_payload = workbook_bytes(req, body)
        except ValueError:
            workbook_payload = None
    if workbook_payload and not body.get("source_type"):
        body["source_type"] = "automation_hub"
        body.setdefault("operation", "apply_bulk")
    try:
        job = create_job(
            _user_id(req, body),
            body,
            workbook_bytes=workbook_payload,
        )
        return success({"job": job, "preview": job.get("execution_plan")})
    except Exception as ex:
        return _job_response(ex)


@app.route(route="firewall/jobs/{task_id}", methods=["GET"])
def firewall_jobs_get(req):
    from services.firewall_jobs import get_job

    try:
        job = get_job(req.route_params.get("task_id"))
        return success({"job": job, "operations": job.get("operations") or []})
    except Exception as ex:
        return _job_response(ex)


@app.route(route="firewall/jobs/{task_id}/operations", methods=["GET"])
def firewall_jobs_operations(req):
    from services import job_store
    from services.firewall_jobs import get_job

    try:
        job = get_job(req.route_params.get("task_id"), include_operations=False)
        operations = job_store.list_operations(job["job_id"])
        return success({"job_id": job["job_id"], "operations": operations})
    except Exception as ex:
        return _job_response(ex)


@app.route(route="firewall/signalr/negotiate", methods=["POST"])
def firewall_jobs_negotiate(req):
    from services import job_events

    if not job_events.is_configured():
        return error("SIGNALR_CONNECTION is not configured.", 503)
    try:
        return success(job_events.negotiate(_user_id(req)))
    except Exception as ex:
        return _job_response(ex)


@app.route(route="firewall/jobs/{task_id}/approve", methods=["POST"])
def firewall_jobs_approve(req):
    from services.firewall_jobs import approve_job

    body = get_body(req)
    approve = _truthy(body.get("approve"), default=True)
    try:
        job = approve_job(
            req.route_params.get("task_id"),
            _user_id(req, body),
            approve=approve,
        )
        return success({"job": job})
    except Exception as ex:
        return _job_response(ex)


@app.service_bus_queue_trigger(
    arg_name="msg",
    queue_name="firewall-jobs",
    connection="SERVICEBUS_CONNECTION",
    is_sessions_enabled=True,
)
def firewall_jobs_worker(msg: func.ServiceBusMessage):
    import json

    from services.firewall_jobs import execute_job

    try:
        body = json.loads(msg.get_body().decode("utf-8"))
    except Exception:
        raise ValueError("Firewall job message is not valid JSON.")
    job_id = body.get("job_id") or body.get("task_id")
    if not job_id:
        raise ValueError("Firewall job message is missing job_id.")
    execute_job(job_id)
