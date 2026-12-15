#!/usr/bin/env python3
"""Test the emergency credentials creation logic."""
import sys
import os
sys.path.insert(0, '/srv/pySysPass')
os.chdir('/srv/pySysPass')

from app.db.base import engine
from app.models.account import EmergencyCredentials
from app.services.auth_service import get_password_hash
from datetime import UTC, datetime, timedelta
from sqlalchemy.orm import Session
import secrets


def create_account(username: str, password: str, mfa_secret: str, is_recovery: bool) -> str:
    db = Session(engine)
    try:
        existing = db.query(EmergencyCredentials).filter(
            EmergencyCredentials.username == username
        ).first()
        if existing:
            print(f"Account '{username}' already exists, deleting...")
            db.delete(existing)
            db.commit()

        password_hash = get_password_hash(password).encode('utf-8')
        password_salt = secrets.token_bytes(32)

        account = EmergencyCredentials(
            username=username,
            password_hash=password_hash,
            password_salt=password_salt,
            mfa_secret=mfa_secret.encode('utf-8'),
            mfa_enabled=True,
            enabled=True,
            is_recovery_account=is_recovery,
            created_at=datetime.now(UTC).replace(tzinfo=None),
        )
        db.add(account)
        db.commit()
        db.refresh(account)

        recovery_token = secrets.token_hex(32)
        account.recovery_token = recovery_token.encode('utf-8')
        account.recovery_token_expires_at = datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=24)
        db.commit()

        print(f"SUCCESS: Account created: {account.username}")
        print(f"RECOVERY_TOKEN: {recovery_token}")
        print(f"TOKEN_EXPIRES: {account.recovery_token_expires_at.isoformat()}")
        print(f"is_active: {account.is_active}")
        print(f"is_recovery: {account.is_recovery}")
        return recovery_token
    except Exception as e:
        db.rollback()
        print(f"ERROR: {e}")
        raise
    finally:
        db.close()


def main():
    # Test creating a break-glass account
    create_account("test-break-glass-1", "TestPassword123!", "JBSWY3DPEHPK3PXP", False)

    # Test creating a recovery account
    create_account("test-recovery-1", "TestPassword123!", "JBSWY3DPEHPK3PXP", True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(1)