"""Runtime configuration for the Zero Trust Assessment Function App.

Collectors authenticate to Microsoft Graph and Azure Resource Manager with the
Function App's managed identity. Persistence uses the PostgreSQL database that
backs the Heimdrix platform. No secrets are stored in source; only environment
values are read here.
"""

from __future__ import annotations

import os


class Settings:
    # -- identity / scopes --------------------------------------------
    TENANT_ID = os.getenv("AZURE_TENANT_ID", "")
    SUBSCRIPTION_ID = os.getenv("AZURE_SUBSCRIPTION_ID", "")

    # Graph + ARM resource targets used for managed identity token requests.
    GRAPH_SCOPE = os.getenv("GRAPH_SCOPE", "https://graph.microsoft.com/.default")
    ARM_SCOPE = os.getenv("ARM_SCOPE", "https://management.azure.com/.default")

    # Optional client id when the managed identity is user-assigned.
    MANAGED_IDENTITY_CLIENT_ID = os.getenv("AZURE_CLIENT_ID", "")

    # -- assessment behaviour -----------------------------------------
    CACHE_TTL_MINUTES = int(os.getenv("ZERO_TRUST_CACHE_TTL_MINUTES", "30"))
    REQUEST_TIMEOUT = int(os.getenv("ZERO_TRUST_REQUEST_TIMEOUT", "30"))
    SAMPLED_USERS = int(os.getenv("ZERO_TRUST_SAMPLED_USERS", "200"))
    SIGNIN_WINDOW = int(os.getenv("ZERO_TRUST_SIGNIN_WINDOW", "80"))

    # -- persistence ---------------------------------------------------
    # Preferred single DSN. When unset the discrete fields below are used.
    DATABASE_URL = os.getenv("ZERO_TRUST_DATABASE_URL", "") or os.getenv(
        "DATABASE_URL", ""
    )
    DB_HOST = os.getenv("ZERO_TRUST_DB_HOST", "")
    DB_PORT = os.getenv("ZERO_TRUST_DB_PORT", "5432")
    DB_NAME = os.getenv("ZERO_TRUST_DB_NAME", "")
    DB_USER = os.getenv("ZERO_TRUST_DB_USER", "")
    DB_PASSWORD = os.getenv("ZERO_TRUST_DB_PASSWORD", "")
    DB_SSLMODE = os.getenv("ZERO_TRUST_DB_SSLMODE", "require")

    HOST_KEY = os.getenv("ZERO_TRUST_HOST_KEY", "")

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
    def persistence_enabled(cls):
        return bool(cls.dsn())
