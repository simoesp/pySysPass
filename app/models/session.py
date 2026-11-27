"""Database-backed session revocation state (ADR-0009 §5, IMPL-017).

This is a Python-native extension table (ADR-0016 §9): sysPass PHP never reads
or writes it, and it is excluded from PHP schema-parity gates via
``is_php_extension``. It replaces the transitional ``data/sessions.json`` file
so every worker and replica observes the same revocation state immediately.

Each row is one revocation record. The ``scope`` discriminator keeps the
existing revocation semantics explicit:

* ``token`` — a revoked JWT ``jti``; ``authenticated_until`` is its expiry.
* ``user`` — bulk revocation for one user; tokens issued before ``not_before``
  are rejected.
* ``global`` — revocation of every session (``session_id = '*'``).
* ``meta`` — bookkeeping (legacy import marker), never used for auth decisions.

``vault_until``, ``ip_address`` and ``user_agent`` are the ADR-0009 §5 session
metadata columns, reserved for the server-side vault context work that follows
this migration; they are nullable so no Python-only semantics are imposed on
PHP-owned data.
"""
from sqlalchemy import Boolean, Column, Float, ForeignKey, Index, String, UniqueConstraint
from sqlalchemy.dialects import mysql

from app.db.base import Base, mysql_integer


def _epoch(*, nullable: bool = True) -> Column:
    """Unix epoch seconds; DOUBLE on MySQL so sub-second ordering is exact."""
    return Column(Float().with_variant(mysql.DOUBLE(), "mysql"), nullable=nullable)


class Session(Base):
    """One server-side session revocation record."""

    __tablename__ = "sessions"
    __table_args__ = (
        UniqueConstraint("session_id", name="uk_sessions_session_id"),
        Index("idx_sessions_user", "user_id"),
        Index("idx_sessions_scope", "scope"),
        Index("idx_sessions_revoked_until", "revoked_until"),
        {"info": {"is_php_extension": True}},
    )

    id = Column(mysql_integer(unsigned=True), primary_key=True, autoincrement=True)
    session_id = Column(String(190), nullable=False)
    user_id = Column(
        mysql_integer(unsigned=True),
        ForeignKey("User.id", name="fk_sessions_user"),
        nullable=True,
    )
    scope = Column(String(16), nullable=False, server_default="token")
    authenticated_until = _epoch()
    vault_until = _epoch()
    revoked = Column(Boolean, nullable=False, server_default="1")
    revoked_until = _epoch()
    not_before = _epoch()
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(512), nullable=True)
    created_at = _epoch(nullable=False)
