"""Shared helpers for the PHP-compatibility guards.

``schemas/dbstructure.sql`` is canonical for PHP-managed tables only. The Python
extension tables introduced by ADR-0010 (service accounts) and ADR-0011 (audit)
are created by Alembic and carry ``info["is_php_extension"]``, so the parity
guards must exempt them through that marker rather than by a hardcoded name list
that could equally silence an unintended PHP-table removal.

Importing this module also guarantees the extension models are registered in
``Base.metadata`` before a guard inspects it. The ORM only knows a table once its
module has been imported, so guards must not depend on import order elsewhere.
"""
from pathlib import Path

import app.models  # noqa: F401  -- PHP-managed tables + storage options
import app.models.audit  # noqa: F401  -- ADR-0011 audit extension tables
import app.models.service_account  # noqa: F401  -- ADR-0010 service-account extension tables
from app.db.base import Base


ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "dbstructure.sql"


def physical_tables():
    return [table for table in Base.metadata.tables.values() if not table.info.get("is_view")]


def php_extension_tables():
    """Tables Python owns outside the PHP schema (ADR-0016 registry)."""
    return [table for table in physical_tables() if table.info.get("is_php_extension")]


def php_managed_tables():
    """Physical tables the upstream PHP application owns."""
    return [table for table in physical_tables() if not table.info.get("is_php_extension")]
