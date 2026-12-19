"""Service vault keyring state table for DB backend (IMPL-043).

Stores the encrypted keyring state with versioning for CAS concurrency control.
No plaintext master/service key material is ever stored in this table.
"""

from datetime import UTC, datetime
from typing import Optional

from sqlalchemy import Column, DateTime, Integer, LargeBinary, String, text
from sqlalchemy.dialects import mysql

from app.db.base import Base, FlexibleBinary, mysql_integer


def _utc_now_naive() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class ServiceVaultKeyringState(Base):
    """Singleton row holding the encrypted service vault keyring state.

    The `data` column contains an AES-256-GCM encrypted JSON blob with the
    same structure as the file backend. The encryption key is derived from
    SERVICE_VAULT_KEY via HKDF-SHA256. The nonce is stored per-row for each write.
    """

    __tablename__ = "service_vault_keyring_state"
    __table_args__ = (
        {"info": {"is_php_extension": True}},
    )

    id = Column(mysql_integer(unsigned=True), primary_key=True, autoincrement=False)
    version = Column(Integer, nullable=False, default=0, server_default=text("0"))
    data = Column(LargeBinary(16384), nullable=False)  # encrypted JSON
    nonce = Column(FlexibleBinary(12, mysql_type=mysql.VARBINARY(12)), nullable=False)
    updated_at = Column(DateTime, default=_utc_now_naive, onupdate=_utc_now_naive, nullable=False)


__all__ = ["ServiceVaultKeyringState"]
