"""Assessment, findings and evidence queries over the canonical tables."""

from __future__ import annotations

from services import db
from services.util import clean, paginate

ASSESSMENT_COLUMNS = """
    id, assessment_id, assessment_type, security_domain, agent_id, asset_id,
    user_id, tenant_id, subscription_id, firewall_id, status, overall_score,
    compliance_score, security_score, risk_level, total_checks, passed_checks,
    failed_checks, error_checks, critical_findings, high_findings,
    medium_findings, low_findings, total_findings, summary, started_at,
    completed_at, created_at, updated_at
"""

FINDING_COLUMNS = """
    id, assessment_id, pillar, category, control_id, control_name, status,
    severity, risk_score, title, finding, detail, observed_value,
    expected_value, remediation, created_at
"""

EVIDENCE_COLUMNS = """
    id, assessment_id, pillar, collector, evidence_type, source, payload,
    collected_at
"""


def _assessment_where(filters):
    clauses = []
    params = {}
    if filters:
        if clean(filters.get("security_domain")):
            clauses.append("security_domain = %(security_domain)s")
            params["security_domain"] = clean(filters.get("security_domain"))
        if clean(filters.get("assessment_type")):
            clauses.append("assessment_type = %(assessment_type)s")
            params["assessment_type"] = clean(filters.get("assessment_type"))
        if clean(filters.get("firewall_id")):
            clauses.append("firewall_id = %(firewall_id)s")
            params["firewall_id"] = clean(filters.get("firewall_id"))
        if clean(filters.get("tenant_id")):
            clauses.append("tenant_id = %(tenant_id)s")
            params["tenant_id"] = clean(filters.get("tenant_id"))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def latest(filters=None):
    where, params = _assessment_where(filters)
    sql = (
        "SELECT " + ASSESSMENT_COLUMNS + " FROM assessments" + where
        + " ORDER BY completed_at DESC NULLS LAST, created_at DESC NULLS LAST LIMIT 1"
    )
    return db.query(sql, params, one=True)


def history(filters=None):
    limit, offset = paginate(filters)
    where, params = _assessment_where(filters)
    params = dict(params)
    params["limit"] = limit
    params["offset"] = offset
    sql = (
        "SELECT " + ASSESSMENT_COLUMNS + " FROM assessments" + where
        + " ORDER BY completed_at DESC NULLS LAST, created_at DESC NULLS LAST"
        + " LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def by_id(assessment_id):
    sql = "SELECT " + ASSESSMENT_COLUMNS + " FROM assessments WHERE assessment_id = %(aid)s LIMIT 1"
    return db.query(sql, {"aid": assessment_id}, one=True)


def findings_for(assessment_id, filters=None):
    limit, offset = paginate(filters)
    clauses = ["assessment_id = %(aid)s"]
    params = {"aid": assessment_id, "limit": limit, "offset": offset}
    if clean(filters.get("pillar")):
        clauses.append("pillar = %(pillar)s")
        params["pillar"] = clean(filters.get("pillar"))
    if clean(filters.get("severity")):
        clauses.append("severity = %(severity)s")
        params["severity"] = clean(filters.get("severity"))
    if clean(filters.get("status")):
        clauses.append("status = %(status)s")
        params["status"] = clean(filters.get("status"))
    sql = (
        "SELECT " + FINDING_COLUMNS + " FROM assessment_findings WHERE "
        + " AND ".join(clauses)
        + " ORDER BY created_at NULLS LAST, id LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def all_findings(filters=None):
    limit, offset = paginate(filters)
    clauses = []
    params = {"limit": limit, "offset": offset}
    if filters:
        mapping = {
            "assessment_id": "assessment_id",
            "severity": "severity",
            "status": "status",
            "pillar": "pillar",
        }
        for key, col in mapping.items():
            value = clean(filters.get(key))
            if value:
                clauses.append(f"{col} = %({key})s")
                params[key] = value
        if clean(filters.get("security_domain")):
            clauses.append(
                "assessment_id IN (SELECT assessment_id FROM assessments WHERE security_domain = %(security_domain)s)"
            )
            params["security_domain"] = clean(filters.get("security_domain"))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        "SELECT " + FINDING_COLUMNS + " FROM assessment_findings" + where
        + " ORDER BY created_at NULLS LAST, id LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def evidence_for(assessment_id, filters=None):
    limit, offset = paginate(filters)
    clauses = ["assessment_id = %(aid)s"]
    params = {"aid": assessment_id, "limit": limit, "offset": offset}
    if clean(filters.get("pillar")):
        clauses.append("pillar = %(pillar)s")
        params["pillar"] = clean(filters.get("pillar"))
    if clean(filters.get("collector")):
        clauses.append("collector = %(collector)s")
        params["collector"] = clean(filters.get("collector"))
    sql = (
        "SELECT " + EVIDENCE_COLUMNS + " FROM assessment_evidence WHERE "
        + " AND ".join(clauses)
        + " ORDER BY collected_at NULLS LAST, id LIMIT %(limit)s OFFSET %(offset)s"
    )
    return db.query(sql, params)


def zero_trust_pillar(assessment_id, pillar, limit=None):
    assessment = by_id(assessment_id)
    if assessment is None:
        return None
    findings = findings_for(assessment_id, {"pillar": pillar, "limit": limit or 200})
    evidence = evidence_for(assessment_id, {"pillar": pillar, "limit": limit or 200})
    return assessment, findings, evidence
