"""PostgreSQL access for the Heimdrix Data service.

Provides a small connection helper plus formatting utilities that turn
psycopg2 rows into JSON-ready dictionaries (uuid -> str, timestamps -> ISO-8601,
jsonb already decoded by psycopg2). Connections are read-only for the query
endpoints; the schema bootstrap endpoint runs its own additive DDL.
"""

from __future__ import annotations

import datetime as _dt
import uuid

import psycopg2
import psycopg2.extras

from services.settings import Settings


class DatabaseUnavailable(RuntimeError):
    pass


def connect():
    dsn = Settings.dsn()
    if not dsn:
        raise DatabaseUnavailable("Database connection string is not configured")
    conn = psycopg2.connect(
        dsn,
        connect_timeout=Settings.CONNECT_TIMEOUT,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )
    return conn


def read_connect():
    conn = connect()
    conn.set_session(readonly=True, autocommit=True)
    return conn


def _iso(value):
    if value is None:
        return None
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=_dt.timezone.utc)
        return value.astimezone(_dt.timezone.utc).isoformat()
    if isinstance(value, _dt.date):
        return value.isoformat()
    return value


def serialize(value):
    """Convert a single column value into a JSON-safe scalar."""

    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (_dt.datetime, _dt.date)):
        return _iso(value)
    if isinstance(value, _dt.timedelta):
        return value.total_seconds()
    return value


def row_to_dict(row):
    if row is None:
        return None
    return {k: serialize(v) for k, v in dict(row).items()}


def rows_to_dicts(rows):
    return [row_to_dict(r) for r in rows]


def query(sql, params=None, one=False):
    """Run a read query and return dict(s).

    Returns ``None`` (one) or ``[]`` on failure-free empty results.
    """

    conn = read_connect()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or {})
            if one:
                return row_to_dict(cur.fetchone())
            return rows_to_dicts(cur.fetchall())
    finally:
        conn.close()


def ping():
    conn = read_connect()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            cur.fetchone()
        return True
    finally:
        conn.close()


def existing_tables(names):
    conn = read_connect()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT table_name FROM information_schema.tables
                WHERE table_schema = 'public' AND table_name = ANY(%s)
                """,
                (list(names),),
            )
            return {r["table_name"] for r in cur.fetchall()}
    finally:
        conn.close()


def execute(sql, params=None):
    conn = connect()
    conn.autocommit = True
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or {})
        return True
    finally:
        conn.close()
