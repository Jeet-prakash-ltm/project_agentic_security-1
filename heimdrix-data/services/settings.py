"""Runtime configuration for the Heimdrix Data Function App.

Reads the PostgreSQL DSN (and optional discrete connection fields) from the
environment. No secrets live in source; the DSN is provided by the Function
App application settings.
"""

from __future__ import annotations

import os


class Settings:
    # -- persistence ---------------------------------------------------
    DATABASE_URL = os.getenv("HEIMDRIX_DATABASE_URL", "") or os.getenv(
        "ZERO_TRUST_DATABASE_URL", ""
    ) or os.getenv("DATABASE_URL", "")
    DB_HOST = os.getenv("HEIMDRIX_DB_HOST", "")
    DB_PORT = os.getenv("HEIMDRIX_DB_PORT", "5432")
    DB_NAME = os.getenv("HEIMDRIX_DB_NAME", "ltm_security")
    DB_USER = os.getenv("HEIMDRIX_DB_USER", "")
    DB_PASSWORD = os.getenv("HEIMDRIX_DB_PASSWORD", "")
    DB_SSLMODE = os.getenv("HEIMDRIX_DB_SSLMODE", "require")

    # -- limits --------------------------------------------------------
    MAX_LIMIT = int(os.getenv("HEIMDRIX_MAX_LIMIT", "200"))
    DEFAULT_LIMIT = int(os.getenv("HEIMDRIX_DEFAULT_LIMIT", "50"))
    CONNECT_TIMEOUT = int(os.getenv("HEIMDRIX_CONNECT_TIMEOUT", "10"))
    TCP_TIMEOUT = float(os.getenv("HEIMDRIX_TCP_TIMEOUT", "2.5"))

    # -- firewall live probe ------------------------------------------
    FIREWALL_PROBE_PORTS = tuple(
        int(p) for p in os.getenv("HEIMDRIX_PROBE_PORTS", "443,22").split(",") if p.strip()
    )
    DEVICE_LOOKBACK_DAYS = int(os.getenv("HEIMDRIX_DEVICE_LOOKBACK_DAYS", "7"))

    @classmethod
    def dsn(cls):
        if cls.DATABASE_URL:
            return cls.DATABASE_URL
        if not (cls.DB_HOST and cls.DB_NAME and cls.DB_USER):
            return ""
        from urllib.parse import quote_plus

        pwd = quote_plus(cls.DB_PASSWORD or "")
        return (
            "postgresql://{user}:{pwd}@{host}:{port}/{name}?sslmode={sslmode}".format(
                user=cls.DB_USER,
                pwd=pwd,
                host=cls.DB_HOST,
                port=cls.DB_PORT,
                name=cls.DB_NAME,
                sslmode=cls.DB_SSLMODE,
            )
        )

    @classmethod
    def database_enabled(cls):
        return bool(cls.dsn())
