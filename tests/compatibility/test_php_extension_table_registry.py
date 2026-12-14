"""Registry guard for PHP-extension tables introduced by ADR-0016.

The canonical PHP schema (``schemas/dbstructure.sql``) is the source of truth for
PHP-managed tables only. Python-extension tables -- those carrying
``info["is_php_extension"]`` -- are created by Alembic instead, so they must be
registered in the explicit allowlist below: that makes the extension surface a
reviewed decision rather than something that silently slips past a schema-parity
check because the marker happened to be set.
"""
import re

from app.db.bootstrap import VIEW_TABLES
from tests.compatibility.extension_models import (
    SCHEMA_PATH,
    php_extension_tables,
    php_managed_tables,
)

#: The reviewed set of Python-owned tables that live outside the PHP schema.
#: Adding a table here is a documentation-governance decision (ADR-0016).
PYTHON_EXTENSION_TABLES = {
    "audit_access_logs",
    "audit_archives",
    "audit_events",
    "audit_retention_policies",
    "emergency_credentials",
    "service_accounts",
    "service_auth_tokens",
    "service_vault_contexts",
    "service_vault_grants",
    "service_vault_keyring_state",
}


def test_php_extension_registry_matches_mapped_tables():
    assert {table.name for table in php_extension_tables()} == PYTHON_EXTENSION_TABLES


def test_php_extension_tables_are_absent_from_the_php_schema():
    schema = SCHEMA_PATH.read_text(encoding="utf-8").lower()
    for name in PYTHON_EXTENSION_TABLES:
        assert f"create table `{name}`" not in schema, name


def test_php_managed_tables_never_enter_the_extension_registry():
    assert not {table.name for table in php_managed_tables()} & PYTHON_EXTENSION_TABLES


def test_canonical_php_schema_covers_every_php_managed_table():
    schema = SCHEMA_PATH.read_text(encoding="utf-8")
    declared = re.findall(
        r"CREATE TABLE\s+`?([A-Za-z][A-Za-z0-9_]*)`?", schema, flags=re.IGNORECASE
    )
    # Views are mapped as tables in the ORM but declared with CREATE VIEW.
    tables_in_schema = {name for name in declared if name not in VIEW_TABLES}

    assert tables_in_schema == {table.name for table in php_managed_tables()}
