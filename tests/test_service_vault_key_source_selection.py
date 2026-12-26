"""SERVICE_VAULT_KEY_SOURCE selection matrix (owner decision D-a, 2026-11-28).

Precedence and selection contract for
``app.core.service_vault_crypto.resolve_service_vault_key`` and the startup
validation in ``app.core.config.validate_production_settings``:

- SERVICE_VAULT_KEY_SOURCE values: 'env' (SERVICE_VAULT_KEY from
  environment/settings), 'keyring' (the keyring's current master key), unset.
- Unset + exactly one source present -> that source is used.
- Unset + BOTH env/settings key and keyring present -> refuse, with a
  remediation naming SERVICE_VAULT_KEY_SOURCE.
- The selected source is validated (present, readable, >= 32 bytes, valid
  current keyring key). A failure of the selected source is an error: never
  a fallback to the other source, never an ephemeral key.
- Vault disabled (no source present at all): the key is optional.
"""
import json
import os
from pathlib import Path

import pytest

from app.core import service_vault_crypto as crypto
from app.core import service_vault_keyring as kr
from app.core.config import Settings, settings, validate_production_settings

# Captured at import time, before conftest's session-scoped
# _apply_vault_key_precedence wrapper replaces the module attribute: tests
# here must exercise the real selection logic, not the env-override wrapper.
_REAL_RESOLVE = crypto.resolve_service_vault_key

ENV_KEY = "test-service-vault-key-32bytes-long!!"
#: resolve_service_vault_key normalizes/truncates key material to 32 bytes.
ENV_KEY_BYTES = ENV_KEY.encode("utf-8")[:32]
KEYRING_KEY_HEX = "ab" * 32
KEYRING_KEY_BYTES = bytes.fromhex(KEYRING_KEY_HEX)


@pytest.fixture(autouse=True)
def _isolated_key_source_state(monkeypatch, tmp_path):
    """Control all three inputs: env key, keyring, SERVICE_VAULT_KEY_SOURCE."""
    monkeypatch.setattr(crypto, "resolve_service_vault_key", _REAL_RESOLVE)
    monkeypatch.delenv(crypto.SERVICE_VAULT_KEY_ENV, raising=False)
    monkeypatch.delenv(crypto.SERVICE_VAULT_KEY_SOURCE_ENV, raising=False)
    monkeypatch.delenv(kr.KEYRING_ENV, raising=False)
    monkeypatch.setattr(settings, "SERVICE_VAULT_KEY", None)
    monkeypatch.setattr(settings, "SERVICE_VAULT_KEY_SOURCE", None)
    kr._keyring_path_cache = None
    kr._keyring_cache = None
    kr._keyring_store = None
    yield tmp_path
    kr._keyring_path_cache = None
    kr._keyring_cache = None
    kr._keyring_store = None


def _write_keyring(path: Path, *, current: str = "v1", keys: dict | None = None) -> Path:
    keys = keys if keys is not None else {"v1": {"key": KEYRING_KEY_HEX, "created_at": "2026-11-29T00:00:00+00:00"}}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "_version": 1,
        "current": current,
        "keys": keys,
        "service_deks": {},
    }), encoding="utf-8")
    os.chmod(path, 0o400)
    return path


def _use_keyring(monkeypatch, path: Path) -> None:
    monkeypatch.setenv(kr.KEYRING_ENV, str(path))
    kr._keyring_path_cache = None
    kr._keyring_cache = None


def _set_env_key(monkeypatch, value: str) -> None:
    monkeypatch.setenv(crypto.SERVICE_VAULT_KEY_ENV, value)


def _set_source(monkeypatch, value: str) -> None:
    monkeypatch.setenv(crypto.SERVICE_VAULT_KEY_SOURCE_ENV, value)


# ─── Selection matrix ────────────────────────────────────────────────────

def test_none_present_vault_disabled_key_optional(monkeypatch):
    assert crypto.select_service_vault_key_source() is None
    # Vault disabled: startup validation accepts (key optional).
    assert crypto.validate_service_vault_key_source() is None
    # Point-of-use resolution still fails closed when actually needed.
    with pytest.raises(crypto.ServiceVaultKeyError, match="not configured"):
        _REAL_RESOLVE()


def test_env_only_autoselected(monkeypatch):
    _set_env_key(monkeypatch, ENV_KEY)
    assert crypto.select_service_vault_key_source() == "env"
    assert _REAL_RESOLVE() == ENV_KEY_BYTES
    assert crypto.validate_service_vault_key_source() is None


def test_keyring_only_autoselected(monkeypatch, tmp_path):
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    assert crypto.select_service_vault_key_source() == "keyring"
    assert _REAL_RESOLVE() == KEYRING_KEY_BYTES
    assert crypto.validate_service_vault_key_source() is None


def test_both_present_without_source_refuses(monkeypatch, tmp_path):
    _set_env_key(monkeypatch, ENV_KEY)
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    # Startup-facing selection refuses the ambiguous dual-source config...
    with pytest.raises(crypto.ServiceVaultKeyError, match="SERVICE_VAULT_KEY_SOURCE"):
        crypto.select_service_vault_key_source()
    # ...and startup validation reports it as an error naming the setting.
    error = crypto.validate_service_vault_key_source()
    assert error is not None and "SERVICE_VAULT_KEY_SOURCE" in error
    # Point-of-use resolve keeps the legacy precedence (keyring first) so
    # contexts stay decryptable; the startup refusal is the D-a enforcement.
    assert _REAL_RESOLVE() == KEYRING_KEY_BYTES


def test_both_present_with_source_env(monkeypatch, tmp_path):
    _set_env_key(monkeypatch, ENV_KEY)
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    _set_source(monkeypatch, "env")
    assert crypto.select_service_vault_key_source() == "env"
    key = _REAL_RESOLVE()
    assert key == ENV_KEY_BYTES
    assert key != KEYRING_KEY_BYTES  # no silent keyring use
    assert crypto.validate_service_vault_key_source() is None


def test_both_present_with_source_keyring(monkeypatch, tmp_path):
    _set_env_key(monkeypatch, ENV_KEY)
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    _set_source(monkeypatch, "keyring")
    assert crypto.select_service_vault_key_source() == "keyring"
    key = _REAL_RESOLVE()
    assert key == KEYRING_KEY_BYTES
    assert key != ENV_KEY_BYTES  # no silent env fallback
    assert crypto.validate_service_vault_key_source() is None


def test_invalid_source_value_is_an_error(monkeypatch, tmp_path):
    _set_env_key(monkeypatch, ENV_KEY)
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    _set_source(monkeypatch, "bogus")
    with pytest.raises(crypto.ServiceVaultKeyError, match="SERVICE_VAULT_KEY_SOURCE"):
        crypto.select_service_vault_key_source()
    with pytest.raises(crypto.ServiceVaultKeyError, match="SERVICE_VAULT_KEY_SOURCE"):
        _REAL_RESOLVE()
    error = crypto.validate_service_vault_key_source()
    assert error is not None and "SERVICE_VAULT_KEY_SOURCE" in error


def test_selected_env_source_missing_no_fallback(monkeypatch, tmp_path):
    # Keyring present, but source=env and no env key: error, no fallback.
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    _set_source(monkeypatch, "env")
    with pytest.raises(crypto.ServiceVaultKeyError, match="refusing to fall back"):
        _REAL_RESOLVE()
    error = crypto.validate_service_vault_key_source()
    assert error is not None and "refusing to fall back" in error


def test_selected_keyring_source_missing_no_fallback(monkeypatch):
    # Env key present, but source=keyring and no keyring: error, no fallback.
    _set_env_key(monkeypatch, ENV_KEY)
    _set_source(monkeypatch, "keyring")
    with pytest.raises(crypto.ServiceVaultKeyError, match="refusing to fall back"):
        _REAL_RESOLVE()
    error = crypto.validate_service_vault_key_source()
    assert error is not None and "refusing to fall back" in error


def test_selected_env_source_too_short_is_an_error(monkeypatch):
    _set_env_key(monkeypatch, "too-short")
    _set_source(monkeypatch, "env")
    with pytest.raises(crypto.ServiceVaultKeyError, match="at least 32 bytes"):
        _REAL_RESOLVE()
    error = crypto.validate_service_vault_key_source()
    assert error is not None and "at least 32 bytes" in error


def test_keyring_without_valid_current_key_is_an_error(monkeypatch, tmp_path):
    # 'current' points at a key id that is not in 'keys'.
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json", current="v9"))
    _set_source(monkeypatch, "keyring")
    with pytest.raises(crypto.ServiceVaultKeyError, match="valid current master key"):
        _REAL_RESOLVE()
    error = crypto.validate_service_vault_key_source()
    assert error is not None and "valid current master key" in error


# ─── Startup validation (validate_production_settings) ──────────────────

def _production_config() -> Settings:
    return Settings(
        _env_file=None,
        DEBUG=False,
        DATABASE_URL="sqlite://",
        SECRET_KEY="s" * 48,
        ENCRYPTION_KEY="e" * 48,
        AUDIT_HMAC_KEY="h" * 48,
    )


def test_startup_accepts_vault_disabled(monkeypatch):
    validate_production_settings(_production_config())  # no source present: key optional


def test_startup_accepts_single_env_source(monkeypatch):
    _set_env_key(monkeypatch, ENV_KEY)
    validate_production_settings(_production_config())


def test_startup_refuses_both_sources_without_source_setting(monkeypatch, tmp_path):
    _set_env_key(monkeypatch, ENV_KEY)
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    with pytest.raises(RuntimeError, match="SERVICE_VAULT_KEY_SOURCE"):
        validate_production_settings(_production_config())


def test_startup_refuses_invalid_source_value(monkeypatch):
    _set_env_key(monkeypatch, ENV_KEY)
    _set_source(monkeypatch, "bogus")
    with pytest.raises(RuntimeError, match="SERVICE_VAULT_KEY_SOURCE"):
        validate_production_settings(_production_config())


def test_startup_accepts_explicit_source_when_both_present(monkeypatch, tmp_path):
    _set_env_key(monkeypatch, ENV_KEY)
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    _set_source(monkeypatch, "keyring")
    validate_production_settings(_production_config())


def test_startup_refuses_when_selected_source_missing(monkeypatch, tmp_path):
    _use_keyring(monkeypatch, _write_keyring(tmp_path / "kr.json"))
    _set_source(monkeypatch, "env")  # env key absent -> selected source fails
    with pytest.raises(RuntimeError, match="refusing to fall back"):
        validate_production_settings(_production_config())
