"""Service vault key hierarchy per ADR-0010 as amended by §17 (IMPL-014).

The service vault key hierarchy provides:
- A versioned keyring for the master SERVICE_VAULT_KEY (root key)
- Per-service DEKs (Data Encryption Keys) wrapped by the master key
- Independent rotation of per-service DEKs
- AAD binding to service identity

Keyring format (JSON file):
{
    "current": "v1",
    "keys": {
        "v1": {"key": "<64 hex chars>", "created_at": "ISO timestamp"},
        "v2": {"key": "<64 hex chars>", "created_at": "ISO timestamp"}
    },
    "service_deks": {
        "<service_id>": {
            "current_version": "v1",
            "versions": {
                "v1": {"wrapped_key": "<base64>", "wrapped_with_key_id": "v1", "created_at": "ISO timestamp"},
                "v2": {"wrapped_key": "<base64>", "wrapped_with_key_id": "v2", "created_at": "ISO timestamp"}
            }
        }
    }
}
"""
from __future__ import annotations

import base64
import json
import os
import re
import stat
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import BASE_DIR, settings
from app.core.keyring_store import (
    FileKeyringStore,
    KeyringStore,
    KeyringStoreError,
    get_keyring_store,
)

# Constants
_KEY_LENGTH = 32  # AES-256
_IV_LENGTH = 12   # AES-GCM standard nonce
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
KEYRING_ENV = "SERVICE_VAULT_KEYRING_PATH"
#: System-wide keyring (root-owned deployments).
SYSTEM_KEYRING_PATH = Path("/etc/syspass/service-vault-keyring.json")
#: Legacy default: the checkout's config/ directory.
CHECKOUT_KEYRING_PATH = BASE_DIR / "config" / "service-vault-keyring.json"
DEFAULT_KEYRING_PATHS = (
    SYSTEM_KEYRING_PATH,
    CHECKOUT_KEYRING_PATH,
)


def xdg_config_keyring_path() -> Path:
    """Per-user keyring location honoring the XDG base directory spec.

    ``$XDG_CONFIG_HOME/syspass/service-vault-keyring.json`` (default
    ``~/.config/syspass/...``). This is the non-destructive location for
    unprivileged processes when the system path is not writable (T-CFG-05).
    """
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "syspass" / "service-vault-keyring.json"


def default_keyring_candidates() -> list[Path]:
    """Additive fallback chain for the default keyring location.

    Order: system path (``/etc/syspass``) when usable, then the XDG per-user
    config dir, then the checkout's ``config/``. The first *usable* candidate
    wins; usability is probed non-destructively (no directories are created
    just to choose a path).
    """
    return [SYSTEM_KEYRING_PATH, xdg_config_keyring_path(), CHECKOUT_KEYRING_PATH]


def _path_usable(path: Path) -> bool:
    """Non-destructive usability probe.

    An existing file counts only when it is readable *and* actually holds
    keyring key material (a stray/partial file must not shadow the fallback
    chain); otherwise the nearest existing ancestor directory must be
    writable so the keyring can be created there.
    """
    try:
        if path.exists():
            return os.access(path, os.R_OK) and _file_has_key_material(path)
        probe = path.parent
        while not probe.exists():
            if probe.parent == probe:
                return False
            probe = probe.parent
        return os.access(probe, os.W_OK)
    except OSError:
        return False


def _first_usable_default_path() -> Path:
    candidates = default_keyring_candidates()
    for candidate in candidates:
        if _path_usable(candidate):
            return candidate
    return candidates[-1]


# Process-local cache with version-based invalidation (IMPL-043)
# The cache stores (version, data) and invalidates when the version changes.
# This provides multi-process safety: when another process writes, the version
# changes, and the next read in this process will detect the change and reload.
_keyring_cache: Optional[tuple[int, dict]] = None  # (version, data)
_keyring_lock = threading.Lock()
_keyring_path_cache: Optional[Path] = None
#: True when the cached path came from an explicit argument or
#: SERVICE_VAULT_KEYRING_PATH (strict loading); False for default-chain paths.
_keyring_path_explicit: bool = False
#: The KeyringStore instance (lazily initialized)
_keyring_store: Optional[KeyringStore] = None


class ServiceVaultKeyringError(RuntimeError):
    """Base error for service vault keyring failures."""


class ServiceVaultKeyMissingError(ServiceVaultKeyringError):
    """No usable service vault key is configured."""


class ServiceVaultKeyUnreadableError(ServiceVaultKeyringError):
    """The keyring file exists but cannot be parsed or is insufficiently protected."""


class ServiceVaultDecryptError(ServiceVaultKeyringError):
    """A wrapped DEK failed authenticated decryption."""


def keyring_configured() -> bool:
    """Public gate for the additive key-hierarchy layer (IMPL-010 ruling).

    The §13 DEK hierarchy is operator opt-in: active only with an explicit
    SERVICE_VAULT_KEYRING_PATH. Otherwise the environment/settings SERVICE_VAULT_KEY
    stays authoritative for context sealing (ADR-0010 §3/§5/§12).

    Default paths are NOT auto-discovered for activation; they are only used
    when the operator explicitly initializes a keyring there via CLI.
    """
    return bool(os.environ.get(KEYRING_ENV))


def _keyring_path(explicit: Optional[str] = None) -> Path:
    """Resolve the keyring file path.

    Precedence: explicit argument, then ``SERVICE_VAULT_KEYRING_PATH``, then
    the first usable default candidate (system path, XDG per-user config dir,
    checkout config — see ``default_keyring_candidates``). Default paths are
    not auto-discovered for activation (see ``keyring_configured``); the
    fallback chain only selects *where* an explicitly requested keyring lives,
    non-destructively, so unprivileged processes never hit an unwritable
    default (T-CFG-05).
    """
    global _keyring_path_cache, _keyring_path_explicit
    if _keyring_path_cache is not None:
        return _keyring_path_cache

    candidate = explicit or os.environ.get(KEYRING_ENV)
    if candidate:
        _keyring_path_cache = Path(candidate)
        _keyring_path_explicit = True
        return _keyring_path_cache

    # No explicit configuration - pick the first usable default path for
    # creation, but this path is NOT considered "configured" for
    # keyring_configured().
    _keyring_path_cache = _first_usable_default_path()
    _keyring_path_explicit = False
    return _keyring_path_cache


def _file_has_key_material(path: Path) -> bool:
    """A keyring file counts as adopted only once it holds real key material."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    keys = data.get("keys")
    current = data.get("current")
    return isinstance(keys, dict) and bool(keys) and current in keys


def _check_keyring_permissions(path: Path) -> None:
    """Verify keyring file has restrictive permissions (0400 on POSIX)."""
    if os.name != "posix":
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise ServiceVaultKeyUnreadableError(
            f"Service vault keyring {path} is readable/writable by group or others "
            f"(mode {mode:04o}); ADR-0010 requires 0400"
        )


def _load_keyring(path: Path) -> dict:
    """Load and validate the keyring JSON."""
    _check_keyring_permissions(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ServiceVaultKeyUnreadableError(
            f"Service vault keyring {path} is unreadable: {exc}"
        ) from exc

    keys = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(keys, dict) or not keys:
        expected = '{"current": "<id>", "keys": {"<id>": {"key": "<64 hex>"}}}'
        raise ServiceVaultKeyUnreadableError(
            f"Service vault keyring {path} has no 'keys' map "
            f"(expected {expected})"
        )
    return data


def _save_keyring(path: Path, data: dict) -> None:
    """Atomically save the keyring JSON with restrictive permissions.

    IMPL-043: Uses KeyringStore for multi-process safe atomic writes with
    compare-and-swap on version. Invalidates the process-local cache.
    """
    store = _get_keyring_store()
    # Save with CAS (expected_version=None means unconditional save)
    new_version = store.save(data, expected_version=None)
    # Invalidate cache (will be reloaded on next access with new version)
    global _keyring_cache
    with _keyring_lock:
        _keyring_cache = None


def _decode_key(key_id: str, key_data: dict, *, path: Path) -> bytes:
    """Decode a key from the keyring."""
    if not _KEY_ID_PATTERN.match(key_id):
        raise ServiceVaultKeyUnreadableError(
            f"Service vault keyring {path} has an invalid key id {key_id!r}"
        )
    if not isinstance(key_data, dict) or "key" not in key_data:
        raise ServiceVaultKeyUnreadableError(
            f"Service vault key {key_id!r} in {path} missing 'key' field"
        )
    raw = key_data["key"]
    if not isinstance(raw, str) or len(raw) != 64:
        raise ServiceVaultKeyUnreadableError(
            f"Service vault key {key_id!r} in {path} must be 32 bytes (64 hex characters)"
        )
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ServiceVaultKeyUnreadableError(
            f"Service vault key {key_id!r} in {path} is not valid hex"
        ) from exc
    if len(key) != _KEY_LENGTH:
        raise ServiceVaultKeyUnreadableError(
            f"Service vault key {key_id!r} in {path} must be exactly {_KEY_LENGTH} bytes"
        )
    return key


def _get_keyring_store() -> KeyringStore:
    """Get or create the KeyringStore instance (lazily initialized)."""
    global _keyring_store
    if _keyring_store is None:
        _keyring_store = get_keyring_store()
    return _keyring_store


def _get_keyring() -> dict:
    """Get the cached keyring, loading if necessary.

    With an explicit path (argument or ``SERVICE_VAULT_KEYRING_PATH``) the
    load is strict: a missing file raises :class:`ServiceVaultKeyMissingError`
    and an unreadable/key-less file raises :class:`ServiceVaultKeyUnreadableError`.
    With no explicit configuration the default candidate chain is scanned
    and a file that exists but holds no key material is treated as *not
    configured* — skipped, so a stray partial keyring at a shared default
    location can never poison later loads (IMPL-042 review round 1).

    IMPL-043: Uses version-based cache invalidation for multi-process safety.
    The cache stores (version, data) and checks the version on every access.
    When another process writes, the version changes, and the next read in
    this process will detect the change and reload.
    """
    global _keyring_cache
    with _keyring_lock:
        # Check if we have a cached version
        if _keyring_cache is not None:
            cached_version, cached_data = _keyring_cache
            # Check if the version has changed (cheap check)
            store = _get_keyring_store()
            try:
                current_version = store.current_version()
                if current_version == cached_version:
                    return cached_data
            except (KeyringStoreError, OSError):
                # If version check fails, use cached data
                return cached_data

        # Cache miss or version changed - reload
        if _keyring_path_explicit or os.environ.get(KEYRING_ENV):
            path = _keyring_path()
            if not path.is_file():
                raise ServiceVaultKeyMissingError(
                    "No service vault keyring configured: set "
                    f"{KEYRING_ENV} to a keyring file (checked {path})"
                )
            store = _get_keyring_store()
            version, data = store.load()
            _keyring_cache = (version, data)
            return data

        for candidate in default_keyring_candidates():
            if candidate.is_file() and _file_has_key_material(candidate):
                store = FileKeyringStore(candidate)
                version, data = store.load()
                _keyring_cache = (version, data)
                return data

        raise ServiceVaultKeyMissingError(
            "No service vault keyring configured: set "
            f"{KEYRING_ENV} to a keyring file (checked "
            f"{', '.join(str(p) for p in default_keyring_candidates())})"
        )


def keyring_current_master() -> Optional[tuple[str, bytes]]:
    """Return (key_id, key) for the keyring's current master key, or None.

    Unlike :func:`current_master_key` this never falls back to the
    ``SERVICE_VAULT_KEY`` environment variable: it reports only a real
    keyring source — an explicit path or an adopted default-path file that
    holds key material. Used for SERVICE_VAULT_KEY_SOURCE presence
    detection (owner decision D-a).
    """
    try:
        return _current_master_key_impl()
    except (ServiceVaultKeyringError, KeyringStoreError):
        return None


def current_master_key(keyring_path: Optional[str] = None) -> tuple[str, bytes]:
    """Return (key_id, key) for the keyring's current master key.

    ADR-0010 §3 acceptance ruling (IMPL-010): the keyring hierarchy is an
    additive, operator-opt-in layer. With no explicit configuration and no
    keyring file carrying real key material, a caller holding only this
    entry point (e.g. the unlock-artifact seal) falls back to the
    environment/settings SERVICE_VAULT_KEY — which stays authoritative for
    everything else, since the SEAM derives its keys from the environment
    directly (get_service_dek with master_key_override / the flat path).
    """
    if keyring_path:
        # Temporarily override cache
        global _keyring_path_cache, _keyring_cache, _keyring_path_explicit
        old_path = _keyring_path_cache
        old_cache = _keyring_cache
        old_explicit = _keyring_path_explicit
        _keyring_path_cache = Path(keyring_path)
        _keyring_path_explicit = True
        _keyring_cache = None
        try:
            return _current_master_key_impl()
        finally:
            _keyring_path_cache = old_path
            _keyring_cache = old_cache
            _keyring_path_explicit = old_explicit
    try:
        return _current_master_key_impl()
    except ServiceVaultKeyMissingError:
        if keyring_configured():
            raise
        raw = os.environ.get("SERVICE_VAULT_KEY")
        if raw:
            candidate = _normalize_key_material(raw)
            if (isinstance(raw, str) and len(raw) == _KEY_LENGTH * 2
                    and all(c in "0123456789abcdefABCDEF" for c in raw)):
                candidate = bytes.fromhex(raw)
            if len(candidate) >= _KEY_LENGTH:
                return "env:SERVICE_VAULT_KEY", candidate[:_KEY_LENGTH]
        raise


def _current_master_key_impl() -> tuple[str, bytes]:
    data = _get_keyring()
    key_id = data.get("current")
    if not isinstance(key_id, str) or key_id not in data["keys"]:
        raise ServiceVaultKeyUnreadableError(
            f"Service vault keyring {_keyring_path()} 'current' id is missing or not present in 'keys'"
        )
    return key_id, _decode_key(key_id, data["keys"][key_id], path=_keyring_path())


def _master_key_for_id_impl(key_id: str) -> bytes:
    data = _get_keyring()
    keys = data["keys"]
    if key_id not in keys:
        raise ServiceVaultKeyMissingError(
            f"Service vault master key {key_id!r} is not in keyring {_keyring_path()}; "
            "historical contexts need their original key retained"
        )
    return _decode_key(key_id, keys[key_id], path=_keyring_path())


def master_key_for_id(key_id: str, keyring_path: Optional[str] = None) -> bytes:
    """Return the master key stored under key_id (historical keys stay usable)."""
    if keyring_path:
        global _keyring_path_cache, _keyring_cache, _keyring_path_explicit
        old_path = _keyring_path_cache
        old_cache = _keyring_cache
        old_explicit = _keyring_path_explicit
        _keyring_path_cache = Path(keyring_path)
        _keyring_path_explicit = True
        _keyring_cache = None
        try:
            return _master_key_for_id_impl(key_id)
        finally:
            _keyring_path_cache = old_path
            _keyring_cache = old_cache
            _keyring_path_explicit = old_explicit
    return _master_key_for_id_impl(key_id)


def _list_master_key_versions_impl() -> list[str]:
    data = _get_keyring()
    return sorted(data["keys"].keys())


def list_master_key_versions(keyring_path: Optional[str] = None) -> list[str]:
    """List all master key versions in the keyring."""
    if keyring_path:
        global _keyring_path_cache, _keyring_cache, _keyring_path_explicit
        old_path = _keyring_path_cache
        old_cache = _keyring_cache
        old_explicit = _keyring_path_explicit
        _keyring_path_cache = Path(keyring_path)
        _keyring_path_explicit = True
        _keyring_cache = None
        try:
            return _list_master_key_versions_impl()
        finally:
            _keyring_path_cache = old_path
            _keyring_cache = old_cache
            _keyring_path_explicit = old_explicit
    return _list_master_key_versions_impl()


def _normalize_key_material(raw: Any) -> bytes:
    """Coerce configured key material to bytes (str utf-8, base64/hex 32B, bytes)."""
    if isinstance(raw, bytes):
        return raw[:_KEY_LENGTH] if len(raw) > _KEY_LENGTH else raw
    text = str(raw).strip()
    try:
        decoded = base64.b64decode(text, validate=True)
    except Exception:
        decoded = b""
    if decoded and len(decoded) == _KEY_LENGTH and len(text) == 44:
        return decoded
    encoded = text.encode("utf-8")
    return encoded[:_KEY_LENGTH] if len(encoded) > _KEY_LENGTH else encoded


def init_keyring(key_id: str = "v1", keyring_path: Optional[str] = None) -> dict:
    """Initialize a new keyring with the first master key."""
    path = Path(keyring_path) if keyring_path else _keyring_path()
    if path.is_file():
        data = _load_keyring(path)
        if data.get("current") in data.get("keys", {}):
            raise ServiceVaultKeyUnreadableError(
                f"Keyring {path} already has current key {data['current']!r}; use rotate"
            )

    if not _KEY_ID_PATTERN.match(key_id):
        raise ServiceVaultKeyUnreadableError(f"Invalid key id {key_id!r}")

    # Check for SERVICE_VAULT_KEY environment variable for backward compatibility
    env_key = os.environ.get("SERVICE_VAULT_KEY")
    if env_key:
        candidate = _normalize_key_material(env_key)
        if (isinstance(env_key, str) and len(env_key) == _KEY_LENGTH * 2
                and all(c in "0123456789abcdefABCDEF" for c in env_key)):
            candidate = bytes.fromhex(env_key)
        if len(candidate) >= _KEY_LENGTH:
            key = candidate[:_KEY_LENGTH].hex()
        else:
            key = os.urandom(_KEY_LENGTH).hex()
    else:
        key = os.urandom(_KEY_LENGTH).hex()

    now = datetime.now(UTC).isoformat()
    data = {
        "current": key_id,
        "keys": {key_id: {"key": key, "created_at": now}},
        "service_deks": {},
    }
    _save_keyring(path, data)
    return {"initialized": True, "keyring": str(path), "key_id": key_id}


def rotate_master_key(key_id: str, keyring_path: Optional[str] = None) -> dict:
    """Add a new current master key version, retaining old versions."""
    path = Path(keyring_path) if keyring_path else _keyring_path()
    try:
        data = _get_keyring() if path.is_file() else {"current": None, "keys": {}, "service_deks": {}}
    except ServiceVaultKeyMissingError:
        data = {"current": None, "keys": {}, "service_deks": {}}

    if not _KEY_ID_PATTERN.match(key_id):
        raise ServiceVaultKeyUnreadableError(f"Invalid key id {key_id!r}")
    if key_id in data["keys"]:
        raise ServiceVaultKeyUnreadableError(f"Version {key_id!r} already in keyring")

    key = os.urandom(_KEY_LENGTH).hex()
    now = datetime.now(UTC).isoformat()
    data["keys"][key_id] = {"key": key, "created_at": now}
    data["current"] = key_id
    _save_keyring(path, data)

    retained = sorted(k for k in data["keys"] if k != key_id)
    return {"rotated": True, "keyring": str(path), "key_id": key_id, "retained": retained}


# ─── Per-Service DEK Management ────────────────────────────────────────────

def _wrap_dek(dek: bytes, master_key: bytes, service_id: str) -> tuple[bytes, bytes]:
    """Wrap (encrypt) a DEK with the master key using AES-256-GCM.
    Returns (wrapped_key, nonce).
    """
    # Use HKDF to derive a wrapping key from master_key + service_id
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LENGTH,
        info=b"pysyspass-service-dek-wrap-v1",
        salt=service_id.encode("utf-8"),
    ).derive(master_key)

    aesgcm = AESGCM(wrapping_key)
    nonce = os.urandom(_IV_LENGTH)
    # AAD binds to service_id
    aad = f"dek-wrap|{service_id}".encode("utf-8")
    wrapped = aesgcm.encrypt(nonce, dek, aad)
    # Return nonce + ciphertext+tag (AESGCM returns ciphertext+tag concatenated)
    return nonce + wrapped, nonce


def _unwrap_dek(wrapped_blob: bytes, master_key: bytes, service_id: str) -> bytes:
    """Unwrap (decrypt) a DEK with the master key using AES-256-GCM."""
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LENGTH,
        info=b"pysyspass-service-dek-wrap-v1",
        salt=service_id.encode("utf-8"),
    ).derive(master_key)

    aesgcm = AESGCM(wrapping_key)
    nonce = wrapped_blob[:_IV_LENGTH]
    ciphertext = wrapped_blob[_IV_LENGTH:]
    aad = f"dek-wrap|{service_id}".encode("utf-8")
    try:
        return aesgcm.decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise ServiceVaultDecryptError(
            f"Failed to unwrap DEK for service {service_id}: {exc}"
        ) from exc


def _unwrap_dek_with_candidates(
    wrapped_blob: bytes,
    service_id: str,
    master_keys: "list[tuple[str, bytes]]",
) -> bytes:
    """Unwrap only with a master that provably wrapped this DEK.

    The recorded ``wrapped_with_key_id`` is part of the keyring's integrity
    metadata: a caller-supplied SERVICE_VAULT_KEY (env authority, ADR-0010
    §3/§5/§12) that is not the deployment keyring master must NOT unlock the
    DEK — "master password cannot open the vault" is a security contract
    (IMPL-010 ruling item 2: the keyring may decrypt compatibly only with its
    own recorded master; the caller key never silently unlocks foreign DEKs).
    """
    for _label, mk in master_keys:
        try:
            return _unwrap_dek(wrapped_blob, mk, service_id)
        except ServiceVaultDecryptError:
            continue
    raise ServiceVaultDecryptError(
        f"Failed to unwrap DEK for service {service_id}: "
        "no configured master key matches the recorded wrapping key"
    )


def get_service_dek(
    service_id: str,
    *,
    keyring_path: Optional[str] = None,
    master_key_override: Optional[bytes] = None,
) -> tuple[str, bytes]:
    """Get the current DEK for a service, unwrapping it from the keyring.
    Returns (dek_version, dek_bytes).
    """
    path = Path(keyring_path) if keyring_path else _keyring_path()
    data = _get_keyring() if path.is_file() else {"service_deks": {}}

    service_deks = data.get("service_deks", {}).get(service_id)
    if not service_deks:
        raise ServiceVaultKeyMissingError(f"No DEK found for service {service_id}")

    current_version = service_deks.get("current_version")
    versions = service_deks.get("versions", {})
    if not current_version or current_version not in versions:
        raise ServiceVaultKeyMissingError(f"No current DEK version for service {service_id}")

    version_info = versions[current_version]
    wrapped_key_b64 = version_info["wrapped_key"]
    wrapped_with_key_id = version_info["wrapped_with_key_id"]

    wrapped_key = base64.b64decode(wrapped_key_b64)

    if master_key_override is not None:
        # A caller-supplied SERVICE_VAULT_KEY is checked against the keyring's
        # *recorded* master for this DEK: an env key that is not the deployment
        # keyring master must not silently unlock foreign DEKs. The vault
        # context AEAD tag remains the final decision either way.
        candidates: list = []
        try:
            recorded = master_key_for_id(wrapped_with_key_id, keyring_path)
        except (ServiceVaultKeyMissingError, ServiceVaultKeyUnreadableError):
            recorded = None
        if recorded is not None and recorded == master_key_override:
            candidates.append(("override", master_key_override))
        # No match: fall through to the generic raise below via empty list —
        # but honor the override when the keyring has no recorded master for
        # the DEK (hand-written keyrings); the tag still discriminates.
        if not candidates and recorded is None:
            candidates.append(("override-only", master_key_override))
        if not candidates:
            raise ServiceVaultDecryptError(
                f"Failed to unwrap DEK for service {service_id}: caller key "
                "does not match the recorded wrapping key"
            )
        dek = _unwrap_dek_with_candidates(wrapped_key, service_id, candidates)
    else:
        master_key = master_key_for_id(wrapped_with_key_id, keyring_path)
        dek = _unwrap_dek(wrapped_key, master_key, service_id)
    return current_version, dek


def provision_service_dek(
    service_id: str,
    *,
    keyring_path: Optional[str] = None,
    master_key_id: Optional[str] = None,
) -> dict:
    """Generate a new DEK for a service and wrap it with the current master key.
    Returns info about the provisioned DEK.
    """
    path = Path(keyring_path) if keyring_path else _keyring_path()
    try:
        data = _get_keyring() if path.is_file() else {"current": None, "keys": {}, "service_deks": {}}
    except ServiceVaultKeyMissingError:
        # A stray key-less file at a default path counts as "not configured".
        data = {"current": None, "keys": {}, "service_deks": {}}

    # Determine which master key to use
    if master_key_id is None:
        master_key_id, master_key = current_master_key(keyring_path)
    else:
        master_key = master_key_for_id(master_key_id, keyring_path)

    # Generate new DEK
    dek = os.urandom(_KEY_LENGTH)
    dek_version = f"dek-{int(datetime.now(UTC).timestamp() * 1000)}"

    # Wrap the DEK
    wrapped_blob, _ = _wrap_dek(dek, master_key, service_id)
    wrapped_b64 = base64.b64encode(wrapped_blob).decode("ascii")

    now = datetime.now(UTC).isoformat()

    # Update service DEKs
    if "service_deks" not in data:
        data["service_deks"] = {}
    if service_id not in data["service_deks"]:
        data["service_deks"][service_id] = {"current_version": None, "versions": {}}

    data["service_deks"][service_id]["versions"][dek_version] = {
        "wrapped_key": wrapped_b64,
        "wrapped_with_key_id": master_key_id,
        "created_at": now,
    }
    data["service_deks"][service_id]["current_version"] = dek_version

    if data.get("keys") or keyring_path or os.environ.get(KEYRING_ENV):
        _save_keyring(path, data)
    # Otherwise the keyring is ambient (default path, no explicit config) and
    # holds no master key: never persist a key-less keyring file to a shared
    # default location — later loads must treat it as "not configured"
    # (IMPL-042 review round 1).

    return {
        "service_id": service_id,
        "dek_version": dek_version,
        "wrapped_with_key_id": master_key_id,
        "created_at": now,
    }


def rotate_service_dek(
    service_id: str,
    *,
    keyring_path: Optional[str] = None,
    master_key_id: Optional[str] = None,
) -> dict:
    """Rotate the DEK for a specific service (independent rotation).
    Generates a new DEK wrapped with the current (or specified) master key.
    """
    return provision_service_dek(
        service_id, keyring_path=keyring_path, master_key_id=master_key_id
    )


def rewrap_service_deks(
    service_id: str,
    new_master_key_id: str,
    *,
    keyring_path: Optional[str] = None,
) -> dict:
    """Rewrap a service's current DEK with a new master key version.
    Used during master key rotation to migrate DEKs to the new key.
    """
    path = Path(keyring_path) if keyring_path else _keyring_path()
    data = _get_keyring()

    service_deks = data.get("service_deks", {}).get(service_id)
    if not service_deks:
        raise ServiceVaultKeyMissingError(f"No DEK found for service {service_id}")

    current_version = service_deks.get("current_version")
    versions = service_deks.get("versions", {})
    if not current_version or current_version not in versions:
        raise ServiceVaultKeyMissingError(f"No current DEK version for service {service_id}")

    version_info = versions[current_version]
    old_wrapped_b64 = version_info["wrapped_key"]
    old_master_key_id = version_info["wrapped_with_key_id"]

    # Unwrap with old master key
    old_master_key = master_key_for_id(old_master_key_id, keyring_path)
    wrapped_blob = base64.b64decode(old_wrapped_b64)
    dek = _unwrap_dek(wrapped_blob, old_master_key, service_id)

    # Rewrap with new master key
    new_master_key = master_key_for_id(new_master_key_id, keyring_path)
    new_wrapped_blob, _ = _wrap_dek(dek, new_master_key, service_id)
    new_wrapped_b64 = base64.b64encode(new_wrapped_blob).decode("ascii")

    # Update version info
    now = datetime.now(UTC).isoformat()
    versions[current_version] = {
        "wrapped_key": new_wrapped_b64,
        "wrapped_with_key_id": new_master_key_id,
        "created_at": now,
        "rewrapped_from": old_master_key_id,
    }

    _save_keyring(path, data)

    return {
        "service_id": service_id,
        "dek_version": current_version,
        "rewrapped_from": old_master_key_id,
        "rewrapped_to": new_master_key_id,
        "created_at": now,
    }


def rewrap_all_service_deks(
    new_master_key_id: str,
    *,
    keyring_path: Optional[str] = None,
) -> dict:
    """Rewrap all service DEKs with a new master key version.
    Called during master key rotation to migrate all DEKs.
    """
    path = Path(keyring_path) if keyring_path else _keyring_path()
    data = _get_keyring()

    service_deks = data.get("service_deks", {})
    rewrapped = []
    failed = []

    for service_id in service_deks:
        try:
            result = rewrap_service_deks(
                service_id, new_master_key_id, keyring_path=keyring_path
            )
            rewrapped.append(result)
        except Exception as exc:
            failed.append({"service_id": service_id, "error": str(exc)})

    return {
        "rewrapped": rewrapped,
        "failed": failed,
        "total": len(service_deks),
    }


def delete_service_dek(service_id: str, *, keyring_path: Optional[str] = None) -> bool:
    """Delete all DEK versions for a service (e.g., on service account deletion)."""
    path = Path(keyring_path) if keyring_path else _keyring_path()
    data = _get_keyring()

    if "service_deks" in data and service_id in data["service_deks"]:
        del data["service_deks"][service_id]
        _save_keyring(path, data)
        return True
    return False


# ─── CLI Interface ────────────────────────────────────────────────────────

def _cli_keyring_path() -> Path:
    """Get keyring path for CLI, respecting env var."""
    return _keyring_path()


def cli_status() -> int:
    """Report keyring state."""
    path = _cli_keyring_path()
    if not path.is_file():
        print(json.dumps({
            "keyring": str(path),
            "usable": False,
            "detail": "keyring file does not exist",
        }))
        return 1
    try:
        data = _load_keyring(path)
        print(json.dumps({
            "keyring": str(path),
            "usable": True,
            "current_master_key": data.get("current"),
            "master_key_versions": sorted(data["keys"].keys()),
            "service_deks_count": len(data.get("service_deks", {})),
        }))
        return 0
    except ServiceVaultKeyUnreadableError as exc:
        print(json.dumps({
            "keyring": str(path),
            "usable": False,
            "detail": str(exc),
        }))
        return 1


def cli_init(args) -> int:
    """Initialize the keyring."""
    try:
        result = init_keyring(args.key_id, args.keyring_path)
        print(json.dumps(result))
        return 0
    except ServiceVaultKeyUnreadableError as exc:
        print(json.dumps({"initialized": False, "error": str(exc)}), file=sys.stderr)
        return 1


def cli_rotate(args) -> int:
    """Rotate the master key."""
    try:
        result = rotate_master_key(args.key_id, args.keyring_path)
        print(json.dumps(result))
        return 0
    except ServiceVaultKeyUnreadableError as exc:
        print(json.dumps({"rotated": False, "error": str(exc)}), file=sys.stderr)
        return 1


def cli_provision_dek(args) -> int:
    """Provision a DEK for a service."""
    try:
        result = provision_service_dek(args.service_id, keyring_path=args.keyring_path)
        print(json.dumps(result))
        return 0
    except ServiceVaultKeyringError as exc:
        print(json.dumps({"provisioned": False, "error": str(exc)}), file=sys.stderr)
        return 1


def cli_rotate_dek(args) -> int:
    """Rotate a service's DEK."""
    try:
        result = rotate_service_dek(args.service_id, keyring_path=args.keyring_path)
        print(json.dumps(result))
        return 0
    except ServiceVaultKeyringError as exc:
        print(json.dumps({"rotated": False, "error": str(exc)}), file=sys.stderr)
        return 1


def cli_rewrap_all(args) -> int:
    """Rewrap all DEKs with a new master key."""
    try:
        result = rewrap_all_service_deks(args.new_master_key_id, keyring_path=args.keyring_path)
        print(json.dumps(result))
        return 0
    except ServiceVaultKeyringError as exc:
        print(json.dumps({"rewrapped": False, "error": str(exc)}), file=sys.stderr)
        return 1


def cli_delete_dek(args) -> int:
    """Delete a service's DEK."""
    try:
        result = delete_service_dek(args.service_id, keyring_path=args.keyring_path)
        print(json.dumps({"deleted": result}))
        return 0
    except ServiceVaultKeyringError as exc:
        print(json.dumps({"deleted": False, "error": str(exc)}), file=sys.stderr)
        return 1


def main(argv=None) -> int:
    """CLI entry point for service vault keyring management."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Manage the ADR-0010 service vault key hierarchy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--keyring-path",
        help=f"Path to keyring file (default: {KEYRING_ENV} or {DEFAULT_KEYRING_PATHS[0]})",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("status", help="Report keyring state")

    p_init = commands.add_parser("init", help="Generate the first master key")
    p_init.add_argument("--key-id", default="v1")

    p_rot = commands.add_parser("rotate", help="Add a new current master key version")
    p_rot.add_argument("--key-id", required=True)

    p_prov = commands.add_parser("provision-dek", help="Provision a DEK for a service")
    p_prov.add_argument("service_id")

    p_rot_dek = commands.add_parser("rotate-dek", help="Rotate a service's DEK")
    p_rot_dek.add_argument("service_id")

    p_rewrap = commands.add_parser("rewrap-all", help="Rewrap all DEKs with a new master key")
    p_rewrap.add_argument("new_master_key_id")

    p_del = commands.add_parser("delete-dek", help="Delete a service's DEK")
    p_del.add_argument("service_id")

    args = parser.parse_args(argv)

    if args.command == "status":
        return cli_status()
    if args.command == "init":
        return cli_init(args)
    if args.command == "rotate":
        return cli_rotate(args)
    if args.command == "provision-dek":
        return cli_provision_dek(args)
    if args.command == "rotate-dek":
        return cli_rotate_dek(args)
    if args.command == "rewrap-all":
        return cli_rewrap_all(args)
    if args.command == "delete-dek":
        return cli_delete_dek(args)

    return 1


if __name__ == "__main__":
    sys.exit(main())
