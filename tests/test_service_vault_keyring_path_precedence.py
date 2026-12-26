"""Keyring-path precedence unit matrix (IMPL-042, T-CFG-05 / GOV-002).

Path-selection contract for ``app.core.service_vault_keyring``:

1. explicit argument beats everything;
2. ``SERVICE_VAULT_KEYRING_PATH`` beats all defaults;
3. otherwise the first *usable* default candidate wins — system path
   (``/etc/syspass``), then the XDG per-user config dir
   (``$XDG_CONFIG_HOME/syspass`` or ``~/.config/syspass``), then the
   checkout's ``config/`` — probed non-destructively (no chmod, no
   directory creation): an existing file must hold real key material,
   otherwise the nearest existing ancestor must be writable.

Activation is unchanged: ``keyring_configured()`` is true only with an
explicit ``SERVICE_VAULT_KEYRING_PATH`` (opt-in per ADR-0010 §3/§17).
"""
import json
import os
from pathlib import Path

import pytest

from app.core import service_vault_keyring as kr


@pytest.fixture(autouse=True)
def _reset_keyring_caches(monkeypatch, tmp_path):
    monkeypatch.delenv(kr.KEYRING_ENV, raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    kr._keyring_path_cache = None
    kr._keyring_cache = None
    yield
    kr._keyring_path_cache = None
    kr._keyring_cache = None


def _write_valid_keyring(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "current": "v1",
        "keys": {"v1": {"key": "ab" * 32, "created_at": "2026-11-29T00:00:00+00:00"}},
        "service_deks": {},
    }), encoding="utf-8")
    os.chmod(path, 0o400)


def test_explicit_argument_beats_env(monkeypatch, tmp_path):
    env_path = tmp_path / "env.json"
    monkeypatch.setenv(kr.KEYRING_ENV, str(env_path))
    explicit = tmp_path / "explicit.json"
    assert kr._keyring_path(str(explicit)) == explicit


def test_env_beats_defaults(monkeypatch, tmp_path):
    env_path = tmp_path / "env.json"
    monkeypatch.setenv(kr.KEYRING_ENV, str(env_path))
    assert kr._keyring_path() == env_path


def test_system_path_wins_when_usable(monkeypatch, tmp_path):
    system = tmp_path / "etc" / "service-vault-keyring.json"
    monkeypatch.setattr(kr, "SYSTEM_KEYRING_PATH", system)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    # /etc-equivalent not existing but creatable (parent writable) -> usable
    assert kr._keyring_path() == system


def test_xdg_path_used_when_system_not_writable(monkeypatch, tmp_path):
    # Simulate an unwritable system location: existing ancestor without W_OK.
    locked = tmp_path / "locked-etc"
    locked.mkdir()
    os.chmod(locked, 0o500)
    system = locked / "syspass" / "service-vault-keyring.json"
    monkeypatch.setattr(kr, "SYSTEM_KEYRING_PATH", system)
    xdg_base = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_base))
    expected = xdg_base / "syspass" / "service-vault-keyring.json"
    assert kr._keyring_path() == expected


def test_xdg_defaults_to_home_config(monkeypatch, tmp_path):
    locked = tmp_path / "locked-etc"
    locked.mkdir()
    os.chmod(locked, 0o500)
    monkeypatch.setattr(kr, "SYSTEM_KEYRING_PATH", locked / "syspass" / "kr.json")
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    expected = home / ".config" / "syspass" / "service-vault-keyring.json"
    assert kr._keyring_path() == expected


def test_existing_file_without_key_material_is_skipped(monkeypatch, tmp_path):
    # A stray/partial keyring file must not shadow the fallback chain.
    system = tmp_path / "etc" / "service-vault-keyring.json"
    system.parent.mkdir(parents=True)
    system.write_text(json.dumps({"service_deks": {"x": {}}}), encoding="utf-8")
    monkeypatch.setattr(kr, "SYSTEM_KEYRING_PATH", system)
    xdg_base = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_base))
    expected = xdg_base / "syspass" / "service-vault-keyring.json"
    assert kr._keyring_path() == expected


def test_existing_valid_keyring_is_adopted(monkeypatch, tmp_path):
    system = tmp_path / "etc" / "service-vault-keyring.json"
    _write_valid_keyring(system)
    monkeypatch.setattr(kr, "SYSTEM_KEYRING_PATH", system)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert kr._keyring_path() == system


def test_checkout_config_is_last_resort(monkeypatch, tmp_path):
    locked = tmp_path / "locked-etc"
    locked.mkdir()
    os.chmod(locked, 0o500)
    monkeypatch.setattr(kr, "SYSTEM_KEYRING_PATH", locked / "syspass" / "kr.json")
    xdg_base = tmp_path / "locked-xdg"
    xdg_base.mkdir()
    os.chmod(xdg_base, 0o500)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_base))
    checkout = tmp_path / "checkout" / "config" / "service-vault-keyring.json"
    monkeypatch.setattr(kr, "CHECKOUT_KEYRING_PATH", checkout)
    assert kr._keyring_path() == checkout


def test_keyring_configured_only_with_explicit_env(monkeypatch, tmp_path):
    assert kr.keyring_configured() is False
    monkeypatch.setenv(kr.KEYRING_ENV, str(tmp_path / "k.json"))
    assert kr.keyring_configured() is True
