"""Tests for AUDIT_HMAC_KEY validation in production settings."""
import pytest
from app.core.config import Settings, validate_production_settings


@pytest.fixture(autouse=True)
def production_env(monkeypatch):
    """Set up production environment variables for this test module."""
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("SECRET_KEY", "a" * 64)
    monkeypatch.setenv("ENCRYPTION_KEY", "b" * 64)
    monkeypatch.setenv("SYSPASS_PASSWORD_SALT", "salt-value")
    monkeypatch.setenv("SERVICE_VAULT_KEY", "v" * 64)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "a" * 64)


def test_validate_production_settings_passes_with_audit_hmac_key():
    """Settings with AUDIT_HMAC_KEY set should pass validation."""
    validate_production_settings(Settings(AUDIT_HMAC_KEY="a" * 64))


def test_validate_production_settings_rejects_without_audit_hmac_key(monkeypatch):
    """validate_production_settings should reject when AUDIT_HMAC_KEY is None."""
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY must be explicitly configured"):
        validate_production_settings(Settings())


def test_settings_can_be_created_without_audit_hmac_key(monkeypatch):
    """Settings without AUDIT_HMAC_KEY can still be created (optional field)."""
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    s = Settings()
    assert s.AUDIT_HMAC_KEY is None


def test_settings_with_audit_hmac_key():
    """Settings with AUDIT_HMAC_KEY."""
    s = Settings(AUDIT_HMAC_KEY="my-audit-hmac-key")
    assert s.AUDIT_HMAC_KEY == "my-audit-hmac-key"
