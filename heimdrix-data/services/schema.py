"""Canonical schema status and an additive bootstrap.

``bootstrap`` only issues ``CREATE TABLE IF NOT EXISTS`` / ``CREATE INDEX IF NOT
EXISTS`` for the tables this service reads; it never drops or alters existing
objects.
"""

from __future__ import annotations

from services import db

CANONICAL_TABLES = (
    "assessments",
    "assessment_findings",
    "assessment_evidence",
    "managed_firewalls",
    "security_jobs",
    "security_job_operations",
    "reports_history",
    "agent_activity_logs",
    "conversations",
    "messages",
    "insights",
    "agents",
    "cloud_tenants",
    "firewall_jobs",
    "automation_jobs",
    "users",
)

# Minimal, additive definitions. These mirror the live schema closely enough for
# a first-time bootstrap; existing richer tables are left untouched.
_DDL = """
CREATE TABLE IF NOT EXISTS assessments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id varchar UNIQUE,
    assessment_type varchar,
    security_domain varchar,
    agent_id varchar,
    asset_id varchar,
    user_id varchar DEFAULT 'anonymous',
    tenant_id varchar,
    subscription_id varchar,
    firewall_id varchar,
    status varchar,
    overall_score double precision,
    compliance_score double precision,
    security_score double precision,
    risk_level varchar,
    total_checks integer DEFAULT 0,
    passed_checks integer DEFAULT 0,
    failed_checks integer DEFAULT 0,
    error_checks integer DEFAULT 0,
    critical_findings integer DEFAULT 0,
    high_findings integer DEFAULT 0,
    medium_findings integer DEFAULT 0,
    low_findings integer DEFAULT 0,
    total_findings integer DEFAULT 0,
    summary jsonb,
    started_at timestamptz,
    completed_at timestamptz,
    created_at timestamptz DEFAULT now(),
    updated_at timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_assessments_domain ON assessments (security_domain);

CREATE TABLE IF NOT EXISTS assessment_findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id varchar,
    pillar varchar,
    category varchar,
    control_id varchar,
    control_name varchar,
    status varchar,
    severity varchar,
    risk_score double precision,
    title varchar,
    finding text,
    detail text,
    observed_value jsonb,
    expected_value jsonb,
    remediation text,
    created_at timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_findings_assessment ON assessment_findings (assessment_id);

CREATE TABLE IF NOT EXISTS assessment_evidence (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id varchar,
    pillar varchar,
    collector varchar,
    evidence_type varchar,
    source varchar,
    payload jsonb,
    collected_at timestamptz DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_evidence_assessment ON assessment_evidence (assessment_id);

CREATE TABLE IF NOT EXISTS managed_firewalls (
    id serial PRIMARY KEY,
    device_name varchar,
    host_name varchar,
    host_ip varchar,
    host_key varchar,
    created double precision,
    clone_of varchar,
    status varchar,
    last_checked double precision,
    vendor varchar,
    port integer,
    username varchar,
    device_type varchar
);

CREATE TABLE IF NOT EXISTS security_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id varchar UNIQUE,
    user_id varchar,
    status varchar,
    security_domain varchar,
    operation varchar,
    created_at timestamptz DEFAULT now()
);
CREATE TABLE IF NOT EXISTS security_job_operations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id varchar,
    sequence integer,
    source_sheet varchar,
    source_row integer,
    category varchar,
    action varchar,
    object_name varchar,
    status varchar,
    result jsonb,
    error_code varchar,
    error_message text
);

CREATE TABLE IF NOT EXISTS reports_history (
    id serial PRIMARY KEY,
    name varchar,
    type varchar,
    generated_by varchar,
    ts double precision,
    status varchar,
    size varchar,
    download_url varchar,
    user_id varchar,
    firewall varchar,
    assessment_id varchar,
    job_id varchar,
    security_domain varchar,
    storage_reference varchar
);

CREATE TABLE IF NOT EXISTS agent_activity_logs (
    id serial PRIMARY KEY,
    agent_id varchar,
    run_id varchar,
    activity varchar,
    function_name varchar,
    status varchar,
    message text,
    ts double precision,
    meta json
);

CREATE TABLE IF NOT EXISTS conversations (
    id varchar PRIMARY KEY,
    user_id varchar,
    title varchar,
    created double precision,
    updated double precision
);

CREATE TABLE IF NOT EXISTS messages (
    id serial PRIMARY KEY,
    conversation_id varchar,
    role varchar,
    content text,
    tool varchar,
    ts double precision,
    meta json
);

CREATE TABLE IF NOT EXISTS insights (
    id varchar PRIMARY KEY,
    user_id varchar,
    agent_id varchar,
    agent_name varchar,
    agent_type varchar,
    model varchar,
    data json
);

CREATE TABLE IF NOT EXISTS agents (
    id varchar PRIMARY KEY,
    name varchar,
    type varchar,
    model varchar,
    agent_endpoint varchar,
    api_key varchar,
    connected boolean DEFAULT false,
    created_at varchar,
    agent_id varchar
);

CREATE TABLE IF NOT EXISTS cloud_tenants (
    id serial PRIMARY KEY,
    tenant_name varchar,
    tenant_id varchar,
    cloud_provider varchar,
    primary_domain varchar,
    status varchar,
    created double precision
);

CREATE TABLE IF NOT EXISTS firewall_jobs (
    task_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id varchar,
    session_id varchar,
    firewall_host varchar,
    device_group varchar,
    operation varchar,
    panos_job_id varchar,
    status varchar,
    requested_payload jsonb,
    result jsonb,
    error_message text,
    approval_status varchar,
    created_at timestamptz DEFAULT now(),
    started_at timestamptz,
    completed_at timestamptz,
    updated_at timestamptz
);

CREATE TABLE IF NOT EXISTS automation_jobs (
    id serial PRIMARY KEY,
    user_id varchar,
    firewall_name varchar,
    workbook_name varchar,
    actions json,
    playbooks json,
    sheets json,
    status varchar,
    created double precision,
    operations json,
    security_domain varchar
);

CREATE TABLE IF NOT EXISTS users (
    id varchar PRIMARY KEY,
    name varchar,
    email varchar,
    password_hash varchar,
    role varchar,
    created double precision,
    status varchar
);
"""


def table_status():
    existing = db.existing_tables(CANONICAL_TABLES)
    missing = [t for t in CANONICAL_TABLES if t not in existing]
    return {
        "status": "success",
        "tables": list(CANONICAL_TABLES),
        "missing": missing,
        "ready": not missing,
    }


def bootstrap():
    statements = [s.strip() for s in _DDL.split(";") if s.strip()]
    conn = db.connect()
    conn.autocommit = True
    try:
        with conn.cursor() as cur:
            for statement in statements:
                cur.execute(statement)
    finally:
        conn.close()
    return table_status()
