"""Assessment orchestration: run collectors, score, cache, and persist."""

from __future__ import annotations

import logging
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from services import collectors, scoring, store
from services.settings import Settings

logger = logging.getLogger("zero_trust.engine")

RUNNING = {}


def _now():
    return datetime.now(timezone.utc)


def _iso(value):
    return value.isoformat() if value else None


def _run_collectors(progress_cb=None):
    evidence = {}
    names = list(collectors.COLLECTORS.keys())
    total = len(names)
    done = 0
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {
            pool.submit(collectors.COLLECTORS[name]): name for name in names
        }
        for future in as_completed(futures):
            name = futures[future]
            try:
                evidence[name] = future.result()
            except Exception as exc:  # pragma: no cover - defensive
                logger.exception("Collector %s crashed", name)
                evidence[name] = {
                    "available": False,
                    "error": str(exc),
                    "status_code": None,
                }
            done += 1
            if progress_cb:
                progress_cb(done, total)
    return evidence


def _build_payload(assessment_id, scope, evidence, report, summary,
                   started_at, completed_at, cached=False):
    evidence_out = dict(evidence)
    tenant = (evidence.get("tenant_profile") or {}).get("tenant_id") or Settings.TENANT_ID
    evidence_out["tenant_id"] = tenant
    evidence_out["subscription_id"] = Settings.SUBSCRIPTION_ID

    return {
        "function": "StartZeroTrustAssessment",
        "assessment_id": assessment_id,
        "status": "completed",
        "scope": scope,
        "tenant_id": tenant,
        "subscription_id": Settings.SUBSCRIPTION_ID,
        "started_at": _iso(started_at),
        "updated_at": _iso(completed_at),
        "completed_at": _iso(completed_at),
        "progress": 100,
        "message": "Assessment completed.",
        "score": report["score"],
        "summary": summary,
        "evidence": evidence_out,
        "report": report,
        "cached": cached,
        "error": None,
        "cache_ttl_minutes": Settings.CACHE_TTL_MINUTES,
        "cache_age_minutes": 0 if cached else None,
        "cache_expires_at": _iso(
            completed_at.replace(microsecond=0)
        ),
    }


def start_assessment(scope="tenant", force=False):
    """Start (or reuse) an assessment. Returns the start-response dict."""

    if not force:
        cached = store.recent_completed(Settings.CACHE_TTL_MINUTES)
        if cached:
            age = _age_minutes(cached.get("completed_at"))
            payload = dict(cached)
            payload["function"] = "StartZeroTrustAssessment"
            payload["cached"] = True
            payload["cache_ttl_minutes"] = Settings.CACHE_TTL_MINUTES
            payload["cache_age_minutes"] = age
            payload["cache_expires_at"] = _expires(age)
            return payload

    assessment_id = str(uuid.uuid4())
    started = _now()
    RUNNING[assessment_id] = {
        "assessment_id": assessment_id,
        "status": "running",
        "scope": scope,
        "started_at": _iso(started),
        "progress": 5,
    }

    evidence = _run_collectors()
    report, summary = scoring.evaluate(evidence)
    completed = _now()

    payload = _build_payload(
        assessment_id, scope, evidence, report, summary, started, completed
    )
    RUNNING.pop(assessment_id, None)

    try:
        store.save_assessment(payload)
    except Exception:
        logger.exception("Assessment %s completed but was not persisted", assessment_id)
        payload["error"] = "Assessment completed but persistence failed."

    return payload


def get_status(assessment_id, sections=None, full=False):
    """Return a status/status-projection dict, or ``None`` when unknown."""

    cached = store.load_assessment(assessment_id)
    if cached is None:
        if assessment_id in RUNNING:
            return dict(RUNNING[assessment_id])
        return None

    report = cached.get("report") or {}
    projection = scoring.filter_report(report, sections=sections, full=full)
    include_detail = bool(full) or bool(sections)

    out = {
        "function": "GetAssessmentStatus",
        "assessment_id": assessment_id,
        "status": cached.get("status") or "completed",
        "scope": cached.get("scope"),
        "tenant_id": cached.get("tenant_id"),
        "subscription_id": cached.get("subscription_id"),
        "started_at": _iso(cached.get("started_at")),
        "updated_at": _iso(cached.get("updated_at") or cached.get("completed_at")),
        "completed_at": _iso(cached.get("completed_at")),
        "progress": cached.get("progress") or 0,
        "message": cached.get("message"),
        "score": cached.get("score"),
        "summary": cached.get("summary") or {},
        "full": bool(full),
        "sections": list(sections or []),
        "pillars": projection.get("pillars") or {},
        "cache_ttl_minutes": Settings.CACHE_TTL_MINUTES,
        "cache_age_minutes": _age_minutes(cached.get("completed_at")),
        "cache_expires_at": _expires(_age_minutes(cached.get("completed_at"))),
        "error": cached.get("error"),
    }
    if include_detail:
        out["findings"] = projection.get("findings") or []
        out["evidence"] = cached.get("evidence") or {}
    return out


def get_report(assessment_id):
    """Return the full scored report projection, or ``None`` when unknown."""

    cached = store.load_assessment(assessment_id)
    if cached is None:
        return None
    report = cached.get("report") or {}
    return {
        "function": "GetAssessmentReport",
        "assessment_id": assessment_id,
        "status": cached.get("status") or "completed",
        "tenant_id": cached.get("tenant_id"),
        "subscription_id": cached.get("subscription_id"),
        "started_at": _iso(cached.get("started_at")),
        "completed_at": _iso(cached.get("completed_at")),
        "score": cached.get("score"),
        "summary": cached.get("summary") or {},
        "pillars": report.get("pillars") or {},
        "findings": report.get("findings") or [],
        "evidence": cached.get("evidence") or {},
        "message": cached.get("message"),
        "progress": cached.get("progress") or 0,
        "error": cached.get("error"),
    }


def _age_minutes(completed_at):
    if completed_at is None:
        return None
    try:
        if completed_at.tzinfo is None:
            completed_at = completed_at.replace(tzinfo=timezone.utc)
        delta = _now() - completed_at
        return round(delta.total_seconds() / 60, 1)
    except Exception:
        return None


def _expires(age_minutes):
    if age_minutes is None:
        return None
    from datetime import timedelta

    remaining = max(0, Settings.CACHE_TTL_MINUTES - age_minutes)
    return _iso(_now() + timedelta(minutes=remaining))
