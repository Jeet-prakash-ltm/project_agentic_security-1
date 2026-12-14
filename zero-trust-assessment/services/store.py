"""PostgreSQL persistence for Zero Trust assessments.

Completed runs are written to the platform's canonical assessment tables
(``assessments`` + ``assessment_findings`` + ``assessment_evidence``) and to the
legacy ``zero_trust_assessments`` mirror so both the dashboard and historical
readers see the run. Writes are idempotent per ``assessment_id``.
"""

from __future__ import annotations

import json
import logging
import uuid

import psycopg2
import psycopg2.extras

from services.settings import Settings

logger = logging.getLogger("zero_trust.store")

PILLAR_BY_COLLECTOR = {
    "tenant_profile": "Identity",
    "conditional_access": "Identity",
    "identity_security_defaults": "Identity",
    "privileged_roles": "Identity",
    "authentication_methods": "Identity",
    "auth_registration": "Identity",
    "risky_users": "Identity",
    "identity_risk_events": "Identity",
    "application_credentials": "Identity",
    "privileged_eligibility": "Identity",
    "sign_ins": "Identity",
    "access_reviews": "Identity",
    "directory_audits": "Identity",
    "device_compliance": "Devices",
    "managed_devices": "Devices",
    "device_enrollment": "Devices",
    "entra_devices": "Devices",
    "network_security": "Network",
    "sensitivity_labels": "Data",
    "dlp_policies": "Data",
    "sharepoint_settings": "Data",
    "retention_labels": "Data",
    "defender_secure_score": "Infrastructure",
    "defender_assessments": "Infrastructure",
    "infrastructure_security": "Infrastructure",
}

RISK_SCORE_BY_SEVERITY = {"critical": 5, "high": 5, "medium": 3, "low": 1}
STATUS_MAP = {
    "pass": "passed",
    "passed": "passed",
    "fail": "failed",
    "failed": "failed",
    "error": "error",
}


def _connect():
    dsn = Settings.dsn()
    if not dsn:
        raise RuntimeError("Zero Trust persistence is not configured")
    conn = psycopg2.connect(dsn)
    conn.autocommit = False
    return conn


def persistence_available():
    return Settings.persistence_enabled()


def _status_for(raw):
    token = str(raw or "").strip().lower()
    return STATUS_MAP.get(token, token or "unknown")


def _severity_counts(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in findings:
        sev = str(item.get("severity") or "").strip().lower()
        if sev in counts:
            counts[sev] += 1
    return counts


def _risk_level(score, critical, high):
    if critical > 0:
        return "critical"
    if high > 0:
        return "high"
    if score is None:
        return "medium"
    if score < 40:
        return "high"
    if score < 70:
        return "medium"
    return "low"


def load_assessment(assessment_id):
    """Return the last persisted run payload for *assessment_id*, or ``None``."""

    if not persistence_available():
        return None
    conn = _connect()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT assessment_id, status, scope, tenant_id, subscription_id,
                       started_at, updated_at, completed_at, progress, message,
                       score, summary, evidence, report, error
                FROM zero_trust_assessments WHERE assessment_id = %s
                """,
                (assessment_id,),
            )
            row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def recent_completed(ttl_minutes):
    """Return the most recent completed run within *ttl_minutes*, else ``None``."""

    if not persistence_available():
        return None
    conn = _connect()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT assessment_id, status, scope, tenant_id, subscription_id,
                       started_at, updated_at, completed_at, progress, message,
                       score, summary, evidence, report, error
                FROM zero_trust_assessments
                WHERE status = 'completed'
                  AND completed_at >= now() - (%s || ' minutes')::interval
                ORDER BY completed_at DESC
                LIMIT 1
                """,
                (int(ttl_minutes),),
            )
            row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _json(value):
    if value is None:
        return None
    return json.dumps(value, default=str)


def save_assessment(payload):
    """Persist a completed (or in-progress) run. Idempotent per assessment_id."""

    if not persistence_available():
        logger.warning("Persistence disabled; skipping save of %s", payload.get("assessment_id"))
        return False

    assessment_id = str(payload.get("assessment_id"))
    report = payload.get("report") or {}
    findings = [f for f in (report.get("findings") or []) if isinstance(f, dict)]
    evidence = payload.get("evidence") or {}
    summary = payload.get("summary") or {}
    score = payload.get("score")
    counts = _severity_counts(findings)

    conn = _connect()
    try:
        with conn.cursor() as cur:
            # -- legacy mirror ------------------------------------------------
            cur.execute(
                """
                INSERT INTO zero_trust_assessments (
                    assessment_id, status, scope, tenant_id, subscription_id,
                    started_at, updated_at, completed_at, progress, message,
                    score, summary, evidence, report, error
                ) VALUES (
                    %(assessment_id)s, %(status)s, %(scope)s, %(tenant_id)s,
                    %(subscription_id)s, %(started_at)s, %(updated_at)s,
                    %(completed_at)s, %(progress)s, %(message)s, %(score)s,
                    %(summary)s::jsonb, %(evidence)s::jsonb, %(report)s::jsonb,
                    %(error)s
                )
                ON CONFLICT (assessment_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    scope = EXCLUDED.scope,
                    tenant_id = EXCLUDED.tenant_id,
                    subscription_id = EXCLUDED.subscription_id,
                    started_at = EXCLUDED.started_at,
                    updated_at = EXCLUDED.updated_at,
                    completed_at = EXCLUDED.completed_at,
                    progress = EXCLUDED.progress,
                    message = EXCLUDED.message,
                    score = EXCLUDED.score,
                    summary = EXCLUDED.summary,
                    evidence = EXCLUDED.evidence,
                    report = EXCLUDED.report,
                    error = EXCLUDED.error
                """,
                {
                    "assessment_id": assessment_id,
                    "status": payload.get("status"),
                    "scope": payload.get("scope"),
                    "tenant_id": payload.get("tenant_id") or evidence.get("tenant_id"),
                    "subscription_id": payload.get("subscription_id")
                    or evidence.get("subscription_id"),
                    "started_at": payload.get("started_at"),
                    "updated_at": payload.get("updated_at"),
                    "completed_at": payload.get("completed_at"),
                    "progress": payload.get("progress"),
                    "message": payload.get("message"),
                    "score": score,
                    "summary": _json(summary),
                    "evidence": _json(evidence),
                    "report": _json(report),
                    "error": payload.get("error"),
                },
            )

            # -- canonical run row -------------------------------------------
            passed = sum(1 for f in findings if _status_for(f.get("status")) == "passed")
            failed = sum(1 for f in findings if _status_for(f.get("status")) == "failed")
            summary_blob = {
                "source": "zero_trust_assessment",
                "scope": payload.get("scope") or "tenant",
                "checks": summary.get("checks"),
                "passed": summary.get("passed"),
                "failed": summary.get("failed"),
                "errors": summary.get("errors"),
                "progress": payload.get("progress"),
                "message": payload.get("message"),
                "pillars": summary.get("pillars"),
                "severity_counts": counts,
            }
            if payload.get("cached") is not None:
                summary_blob["cached"] = bool(payload.get("cached"))

            cur.execute(
                """
                INSERT INTO assessments (
                    id, assessment_id, assessment_type, security_domain,
                    tenant_id, subscription_id, user_id, status,
                    overall_score, compliance_score, security_score, risk_level,
                    total_checks, passed_checks, failed_checks, error_checks,
                    critical_findings, high_findings, medium_findings,
                    low_findings, total_findings, summary, started_at,
                    completed_at, created_at, updated_at
                ) VALUES (
                    %(id)s, %(assessment_id)s, 'zero_trust', 'zero_trust',
                    %(tenant_id)s, %(subscription_id)s, %(user_id)s, %(status)s,
                    %(score)s, %(score)s, %(score)s, %(risk_level)s,
                    %(total_checks)s, %(passed)s, %(failed)s, %(errors)s,
                    %(critical)s, %(high)s, %(medium)s, %(low)s, %(total_findings)s,
                    %(summary)s::jsonb, %(started_at)s, %(completed_at)s,
                    COALESCE(%(started_at)s, now()), now()
                )
                ON CONFLICT (assessment_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    overall_score = EXCLUDED.overall_score,
                    compliance_score = EXCLUDED.compliance_score,
                    security_score = EXCLUDED.security_score,
                    risk_level = EXCLUDED.risk_level,
                    total_checks = EXCLUDED.total_checks,
                    passed_checks = EXCLUDED.passed_checks,
                    failed_checks = EXCLUDED.failed_checks,
                    error_checks = EXCLUDED.error_checks,
                    critical_findings = EXCLUDED.critical_findings,
                    high_findings = EXCLUDED.high_findings,
                    medium_findings = EXCLUDED.medium_findings,
                    low_findings = EXCLUDED.low_findings,
                    total_findings = EXCLUDED.total_findings,
                    summary = EXCLUDED.summary,
                    started_at = EXCLUDED.started_at,
                    completed_at = EXCLUDED.completed_at,
                    updated_at = now()
                """,
                {
                    "id": str(uuid.uuid4()),
                    "assessment_id": assessment_id,
                    "tenant_id": payload.get("tenant_id") or evidence.get("tenant_id"),
                    "subscription_id": payload.get("subscription_id")
                    or evidence.get("subscription_id"),
                    "user_id": "zero-trust-function",
                    "status": str(payload.get("status") or "completed").lower(),
                    "score": score,
                    "risk_level": _risk_level(score, counts["critical"], counts["high"]),
                    "total_checks": len(findings),
                    "passed": passed,
                    "failed": failed,
                    "errors": summary.get("errors") or 0,
                    "critical": counts["critical"],
                    "high": counts["high"],
                    "medium": counts["medium"],
                    "low": counts["low"],
                    "total_findings": len(findings),
                    "summary": _json(summary_blob),
                    "started_at": payload.get("started_at"),
                    "completed_at": payload.get("completed_at"),
                },
            )

            cur.execute(
                "DELETE FROM assessment_findings WHERE assessment_id = %s",
                (assessment_id,),
            )
            cur.execute(
                "DELETE FROM assessment_evidence WHERE assessment_id = %s",
                (assessment_id,),
            )

            if findings:
                psycopg2.extras.execute_batch(
                    cur,
                    """
                    INSERT INTO assessment_findings (
                        id, assessment_id, pillar, category, control_id,
                        control_name, status, severity, risk_score, title,
                        finding, detail, observed_value, expected_value,
                        remediation, created_at
                    ) VALUES (
                        %(id)s, %(assessment_id)s, %(pillar)s, %(category)s,
                        %(control_id)s, %(control_name)s, %(status)s, %(severity)s,
                        %(risk_score)s, %(title)s, %(finding)s, %(detail)s,
                        %(observed_value)s::jsonb, NULL, %(remediation)s,
                        COALESCE(%(completed_at)s::timestamptz, now())
                    )
                    """,
                    [
                        {
                            "id": str(uuid.uuid4()),
                            "assessment_id": assessment_id,
                            "pillar": f.get("pillar"),
                            "category": f.get("pillar"),
                            "control_id": f.get("id"),
                            "control_name": f.get("title"),
                            "status": _status_for(f.get("status")),
                            "severity": str(f.get("severity") or "").lower() or None,
                            "risk_score": RISK_SCORE_BY_SEVERITY.get(
                                str(f.get("severity") or "").strip().lower()
                            ),
                            "title": f.get("title"),
                            "finding": f.get("detail"),
                            "detail": f.get("detail"),
                            "observed_value": _json(f.get("assessmentLayer")),
                            "remediation": f.get("remediation"),
                            "completed_at": payload.get("completed_at"),
                        }
                        for f in findings
                    ],
                )

            evidence_rows = []
            for collector, body in evidence.items():
                if collector in ("tenant_id", "subscription_id"):
                    continue
                evidence_rows.append(
                    {
                        "id": str(uuid.uuid4()),
                        "assessment_id": assessment_id,
                        "pillar": PILLAR_BY_COLLECTOR.get(collector),
                        "collector": collector,
                        "evidence_type": "collector",
                        "source": collector,
                        "payload": _json(body),
                        "completed_at": payload.get("completed_at"),
                    }
                )
            if evidence_rows:
                psycopg2.extras.execute_batch(
                    cur,
                    """
                    INSERT INTO assessment_evidence (
                        id, assessment_id, pillar, collector, evidence_type,
                        source, payload, collected_at
                    ) VALUES (
                        %(id)s, %(assessment_id)s, %(pillar)s, %(collector)s,
                        %(evidence_type)s, %(source)s, %(payload)s::jsonb,
                        COALESCE(%(completed_at)s::timestamptz, now())
                    )
                    """,
                    evidence_rows,
                )

        conn.commit()
        logger.info("Persisted Zero Trust assessment %s", assessment_id)
        return True
    except Exception:
        conn.rollback()
        logger.exception("Failed to persist assessment %s", assessment_id)
        raise
    finally:
        conn.close()
