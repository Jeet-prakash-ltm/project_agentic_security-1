"""Zero Trust Assessment Function App.

HTTP endpoints (all ``POST``, function-key protected):

* ``StartZeroTrustAssessment``  start or reuse (30-minute cache) a run
* ``GetAssessmentStatus``       poll a run's score/pillar breakdown
* ``GetAssessmentReport``       fetch the full scored report

Completed runs are persisted to PostgreSQL in the platform's canonical
assessment tables and mirrored to ``zero_trust_assessments``.
"""

from __future__ import annotations

import json
import logging

import azure.functions as func

from services import engine

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)

logger = logging.getLogger("zero_trust.entry")


def _json_response(payload, status_code=200, headers=None):
    return func.HttpResponse(
        json.dumps(payload, default=str),
        status_code=status_code,
        mimetype="application/json",
        headers=headers,
    )


def _error(message, status_code):
    return _json_response({"status": "failed", "message": message}, status_code)


def _body(req):
    try:
        return req.get_json() or {}
    except Exception:
        return {}


@app.route(route="StartZeroTrustAssessment", methods=["POST"])
def start_zero_trust_assessment(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    scope = str(body.get("scope") or "tenant").strip() or "tenant"
    force = bool(body.get("force"))
    try:
        result = engine.start_assessment(scope=scope, force=force)
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("StartZeroTrustAssessment failed")
        return _error("Assessment failed: {0}".format(exc), 500)
    return _json_response(result)


@app.route(route="GetAssessmentStatus", methods=["POST"])
def get_assessment_status(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    assessment_id = str(body.get("assessment_id") or "").strip()
    if not assessment_id:
        return _error("assessment_id is required.", 400)
    sections = body.get("sections") or []
    if isinstance(sections, str):
        sections = [sections]
    full = bool(body.get("full"))
    try:
        result = engine.get_status(assessment_id, sections=sections, full=full)
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("GetAssessmentStatus failed")
        return _error("Status lookup failed: {0}".format(exc), 500)
    if result is None:
        return _error("Assessment was not found.", 404)
    return _json_response(result)


@app.route(route="GetAssessmentReport", methods=["POST"])
def get_assessment_report(req: func.HttpRequest) -> func.HttpResponse:
    body = _body(req)
    assessment_id = str(body.get("assessment_id") or "").strip()
    if not assessment_id:
        return _error("assessment_id is required.", 400)
    try:
        result = engine.get_report(assessment_id)
    except Exception as exc:  # pragma: no cover - defensive
        logger.exception("GetAssessmentReport failed")
        return _error("Report lookup failed: {0}".format(exc), 500)
    if result is None:
        return _error("Assessment was not found.", 404)
    return _json_response(result)
