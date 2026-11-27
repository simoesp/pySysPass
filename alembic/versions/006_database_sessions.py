"""Add the ``sessions`` table for database-backed session revocation.

ADR-0009 §5 approves a database backend for authoritative server-side session
state; ADR-0015 §3.3 requires it before multi-worker/multi-replica support can
be claimed; ADR-0016 §12 assigns the table to the Python extension schema and
requires a one-time migration from the transitional ``sessions.json`` file.

This is an additive Python extension migration. It never alters a PHP-owned
table, so PHP can ignore it and a PHP rollback can simply drop it.

Revision ID: 006_database_sessions
Revises: 005_service_accounts
Create Date: 2026-11-27
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

# revision identifiers, used by Alembic.
revision = "006_database_sessions"
down_revision = "005_service_accounts"
branch_labels = None
depends_on = None

_EPOCH = sa.Float().with_variant(mysql.DOUBLE(), "mysql")


def upgrade() -> None:
    op.create_table(
        "sessions",
        sa.Column("id", mysql.INTEGER(unsigned=True), autoincrement=True, nullable=False),
        sa.Column("session_id", sa.String(190), nullable=False),
        sa.Column("user_id", mysql.INTEGER(unsigned=True), nullable=True),
        sa.Column("scope", sa.String(16), server_default="token", nullable=False),
        sa.Column("authenticated_until", _EPOCH, nullable=True),
        sa.Column("vault_until", _EPOCH, nullable=True),
        sa.Column("revoked", sa.Boolean(), server_default=sa.text("1"), nullable=False),
        sa.Column("revoked_until", _EPOCH, nullable=True),
        sa.Column("not_before", _EPOCH, nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(512), nullable=True),
        sa.Column("created_at", _EPOCH, nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("session_id", name="uk_sessions_session_id"),
        sa.Index("idx_sessions_user", "user_id"),
        sa.Index("idx_sessions_scope", "scope"),
        sa.Index("idx_sessions_revoked_until", "revoked_until"),
        sa.ForeignKeyConstraint(["user_id"], ["User.id"], name="fk_sessions_user"),
        mysql_engine="InnoDB",
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_unicode_ci",
    )
    op.execute("ALTER TABLE sessions COMMENT='Python extension table (is_php_extension=true)'")


def downgrade() -> None:
    op.drop_table("sessions")
