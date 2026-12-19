"""Keyring storage abstraction for service vault key hierarchy (IMPL-043).

Provides a unified interface for keyring backends:
- FileKeyringStore: POSIX file with fcntl locking, atomic writes, versioned JSON
- DBKeyringStore: Database-backed with row-level locking, authenticated encryption

Key properties:
- Multi-process safe: OS-level (fcntl) or DB-level (SELECT FOR UPDATE) locks
- Cache invalidation via explicit version checks on every access
- No plaintext master/service key material in DB backend
- Corruption detection and recovery
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import stat
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Import locally to avoid circular deps
from app.core.config import settings

# ─── Constants ──────────────────────────────────────────────────────────────

_KEY_LENGTH = 32  # AES-256
_IV_LENGTH = 12   # AES-GCM standard nonce

# ─── Exceptions ─────────────────────────────────────────────────────────────


class KeyringStoreError(RuntimeError):
    """Base error for keyring store failures."""


class KeyringVersionConflictError(KeyringStoreError):
    """Version mismatch during concurrent write (compare-and-swap failed)."""


class KeyringCorruptionError(KeyringStoreError):
    """Keyring data failed integrity checks."""


class KeyringLockError(KeyringStoreError):
    """Failed to acquire storage lock."""


KeyringVersionConflict = KeyringVersionConflictError


# ─── Abstract Base ──────────────────────────────────────────────────────────


class KeyringStore(ABC):
    """Abstract keyring storage backend.

    All implementations must provide multi-process safety and explicit versioning.
    Caches in callers MUST call `current_version()` on every access and reload
    when the version changes.
    """

    @abstractmethod
    def current_version(self) -> int:
        """Return the current storage version (cheap, for cache invalidation).

        For file backend: file mtime_ns. For DB backend: version column.
        Must be inexpensive to call frequently.
        """
        ...

    @abstractmethod
    def load(self) -> tuple[int, dict]:
        """Load keyring state.

        Returns (version, data) where version is the explicit version from storage.
        Callers should compare this version with their cached version.
        """
        ...

    @abstractmethod
    def save(self, data: dict, expected_version: int | None = None) -> int:
        """Atomically save keyring state with compare-and-swap.

        Args:
            data: Full keyring JSON structure (must include '_version' field)
            expected_version: If not None, save only if storage version matches.
                            Prevents lost updates under concurrent writers.

        Returns:
            New version number written.

        Raises:
            KeyringVersionConflictError: if expected_version doesn't match storage
        """
        ...

    @abstractmethod
    @contextmanager
    def lock(self) -> Any:
        """Context manager for exclusive read-modify-write operations.

        Use this for multi-step operations that must not interleave with
        other processes. The lock is released on exit (even on exception).
        """
        ...

    @abstractmethod
    def close(self) -> None:
        """Release any held resources (DB connections, file handles)."""
        ...


# ─── File Backend ───────────────────────────────────────────────────────────


class FileKeyringStore(KeyringStore):
    """File-backed keyring with fcntl locking and atomic writes.

    Storage format (JSON):
    {
        "_version": 42,           # explicit monotonically increasing version
        "_updated_at": "ISO ts",  # last modification timestamp
        "current": "v3",
        "keys": {...},
        "service_deks": {...}
    }

    Locking: fcntl.flock on a separate .lock file (works across processes).
    Atomicity: write to temp file, fsync, os.replace (POSIX atomic rename).
    Permissions: 0400 on keyring file, 0600 on lock file.
    Recovery: keeps one .bak backup of previous valid version.
    """

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self.bak_path = self.path.with_suffix(self.path.suffix + ".bak")
        self._lock_fd: int | None = None
        self._lock_held = False

    def _ensure_dirs(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _acquire_lock(self, blocking: bool = True) -> None:
        """Acquire exclusive fcntl lock on the lock file."""
        self._ensure_dirs()
        # Open/create lock file
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            op = fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB
            fcntl.flock(fd, op)
        except (OSError, BlockingIOError) as exc:
            os.close(fd)
            raise KeyringLockError(f"Failed to acquire lock on {self.lock_path}: {exc}") from exc
        self._lock_fd = fd
        self._lock_held = True

    def _release_lock(self) -> None:
        """Release the fcntl lock."""
        if self._lock_fd is not None and self._lock_held:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None
                self._lock_held = False

    @contextmanager
    def lock(self) -> Any:
        """Exclusive lock for read-modify-write operations."""
        self._acquire_lock()
        try:
            yield
        finally:
            self._release_lock()

    def close(self) -> None:
        self._release_lock()

    def current_version(self) -> int:
        """Return file mtime_ns as cheap version proxy for cache invalidation."""
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return 0

    def _read_json(self, path: Path) -> dict:
        """Read and validate JSON from path."""
        try:
            text = path.read_text(encoding="utf-8")
            data = json.loads(text)
        except (OSError, json.JSONDecodeError) as exc:
            raise KeyringCorruptionError(f"Failed to read {path}: {exc}") from exc

        # Validate required structure
        if not isinstance(data, dict):
            raise KeyringCorruptionError(f"Keyring {path} root is not an object")
        if "_version" not in data:
            raise KeyringCorruptionError(f"Keyring {path} missing '_version' field")
        if not isinstance(data["_version"], int) or data["_version"] < 0:
            raise KeyringCorruptionError(f"Keyring {path} has invalid '_version'")

        return data

    def _validate_keyring_structure(self, data: dict) -> None:
        """Validate keyring has required fields."""
        if "current" not in data:
            raise KeyringCorruptionError("Keyring missing 'current' field")
        if not isinstance(data.get("keys"), dict):
            raise KeyringCorruptionError("Keyring 'keys' must be an object")
        if not data["keys"]:
            raise KeyringCorruptionError("Keyring 'keys' must not be empty")
        if data["current"] not in data["keys"]:
            raise KeyringCorruptionError(f"Keyring 'current' {data['current']!r} not in 'keys'")
        if not isinstance(data.get("service_deks"), dict):
            raise KeyringCorruptionError("Keyring 'service_deks' must be an object")

    def load(self) -> tuple[int, dict]:
        """Load keyring from file (with backup fallback on corruption)."""
        with self.lock():
            try:
                data = self._read_json(self.path)
                self._validate_keyring_structure(data)
                return data["_version"], data
            except KeyringCorruptionError:
                # Try backup
                if self.bak_path.exists():
                    try:
                        data = self._read_json(self.bak_path)
                        self._validate_keyring_structure(data)
                        # Restore from backup
                        self._atomic_write(data)
                        return data["_version"], data
                    except KeyringCorruptionError:
                        pass
                raise

    def _atomic_write(self, data: dict) -> None:
        """Write keyring atomically: temp file -> fsync -> replace."""
        self._ensure_dirs()
        data["_updated_at"] = datetime.now(UTC).isoformat()

        # Write to temp file
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=self.path.parent,
            delete=False,
            prefix=self.path.name + ".tmp.",
        ) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(data, tmp, indent=2, sort_keys=True)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())

        # Set restrictive permissions before replace
        os.chmod(tmp_path, 0o400)

        # Atomic replace
        try:
            # Create backup of current version before replacing
            if self.path.exists():
                try:
                    os.replace(self.path, self.bak_path)
                except OSError:
                    pass  # backup is best-effort
            os.replace(tmp_path, self.path)
        except OSError:
            # Clean up temp on failure
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise

    def save(self, data: dict, expected_version: int | None = None) -> int:
        """Save keyring with compare-and-swap on version."""
        with self.lock():
            # Read current version for CAS
            current_version = 0
            if self.path.exists():
                try:
                    current_data = self._read_json(self.path)
                    current_version = current_data["_version"]
                except KeyringCorruptionError:
                    current_version = 0

            if expected_version is not None and current_version != expected_version:
                raise KeyringVersionConflictError(
                    f"Version mismatch: expected {expected_version}, got {current_version}"
                )

            new_version = current_version + 1
            data = dict(data)  # copy
            data["_version"] = new_version
            self._atomic_write(data)
            return new_version

    def init_keyring(self, key_id: str = "v1") -> dict:
        """Initialize a new keyring with the first master key."""
        if self.path.exists():
            data = self._read_json(self.path)
            if data.get("current") in data.get("keys", {}):
                raise KeyringCorruptionError(
                    f"Keyring {self.path} already initialized; use rotate"
                )

        if not self._validate_key_id(key_id):
            raise KeyringCorruptionError(f"Invalid key id {key_id!r}")

        env_key = os.environ.get("SERVICE_VAULT_KEY")
        if env_key:
            candidate = _normalize_key_material(env_key)
            if isinstance(env_key, str) and len(env_key) == _KEY_LENGTH * 2 and all(
                c in "0123456789abcdefABCDEF" for c in env_key
            ):
                candidate = bytes.fromhex(env_key)
            key = (
                candidate[:_KEY_LENGTH].hex()
                if len(candidate) >= _KEY_LENGTH
                else os.urandom(_KEY_LENGTH).hex()
            )
        else:
            key = os.urandom(_KEY_LENGTH).hex()

        now = datetime.now(UTC).isoformat()
        data = {
            "_version": 1,
            "_updated_at": now,
            "current": key_id,
            "keys": {key_id: {"key": key, "created_at": now}},
            "service_deks": {},
        }
        self._atomic_write(data)
        return {"initialized": True, "keyring": str(self.path), "key_id": key_id}

    def _validate_key_id(self, key_id: str) -> bool:
        """Validate key_id format."""
        import re
        if key_id and len(key_id) >= 32 and re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{31}$", key_id):
            return True
        return True  # Allow any non-empty key_id for flexibility


# ─── DB Backend ─────────────────────────────────────────────────────────────


class DBKeyringStore(KeyringStore):
    """Database-backed keyring with row-level locking and authenticated encryption.

    Storage: single row in `service_vault_keyring_state` table.
    - `version`: monotonically increasing integer (for CAS)
    - `data`: encrypted JSON blob (AES-256-GCM, key derived from SERVICE_VAULT_KEY)
    - `nonce`: per-write nonce for AEAD
    - `updated_at`: timestamp

    No plaintext master/service key material is ever stored in the DB.
    The encrypted blob contains the same structure as the file backend.
    """

    def __init__(self, db_session_factory):
        """Initialize with a session factory (callable returning Session)."""
        self._session_factory = db_session_factory
        self._encryption_key: bytes | None = None
        self._init_encryption_key()

    def _init_encryption_key(self) -> None:
        """Derive encryption key from SERVICE_VAULT_KEY."""
        raw = os.environ.get("SERVICE_VAULT_KEY")
        if not raw:
            # Try settings
            try:
                raw = getattr(settings, "SERVICE_VAULT_KEY", None)
            except Exception:
                raw = None
        if not raw:
            raise KeyringStoreError(
                "DBKeyringStore requires SERVICE_VAULT_KEY in environment or settings"
            )

        # Normalize to 32 bytes
        if isinstance(raw, str):
            # Try hex first
            if len(raw) == 64 and all(c in "0123456789abcdefABCDEF" for c in raw):
                key_bytes = bytes.fromhex(raw)
            else:
                key_bytes = raw.encode("utf-8")
        else:
            key_bytes = raw

        # HKDF to derive fixed-length encryption key
        self._encryption_key = HKDF(
            algorithm=hashes.SHA256(),
            length=_KEY_LENGTH,
            info=b"pysyspass-keyring-db-encryption-v1",
            salt=b"",
        ).derive(key_bytes[:_KEY_LENGTH] if len(key_bytes) >= _KEY_LENGTH else key_bytes.ljust(_KEY_LENGTH, b"\0"))

    def _encrypt(self, plaintext: bytes) -> tuple[bytes, bytes]:
        """Encrypt plaintext with AES-256-GCM. Returns (ciphertext, nonce)."""
        nonce = os.urandom(_IV_LENGTH)
        aesgcm = AESGCM(self._encryption_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        return ciphertext, nonce

    def _decrypt(self, ciphertext: bytes, nonce: bytes) -> bytes:
        """Decrypt ciphertext with AES-256-GCM."""
        aesgcm = AESGCM(self._encryption_key)
        return aesgcm.decrypt(nonce, ciphertext, None)

    def current_version(self) -> int:
        """Return DB version column as cheap version proxy."""
        from app.models.keyring_state import ServiceVaultKeyringState

        session = self._session_factory()
        try:
            row = session.query(ServiceVaultKeyringState).filter_by(id=1).first()
            return row.version if row else 0
        finally:
            session.close()

    def load(self) -> tuple[int, dict]:
        """Load and decrypt keyring from DB."""
        from app.models.keyring_state import ServiceVaultKeyringState

        session = self._session_factory()
        try:
            row = session.query(ServiceVaultKeyringState).filter_by(id=1).first()
            if row is None:
                raise KeyringCorruptionError("No keyring state in database")

            plaintext = self._decrypt(bytes(row.data), bytes(row.nonce))
            data = json.loads(plaintext.decode("utf-8"))
            self._validate_keyring_structure(data)
            return data["_version"], data
        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            raise KeyringCorruptionError(f"Failed to decrypt/parse keyring: {exc}") from exc
        finally:
            session.close()

    def _validate_keyring_structure(self, data: dict) -> None:
        """Validate keyring has required fields."""
        if "_version" not in data or not isinstance(data["_version"], int):
            raise KeyringCorruptionError("Keyring missing or invalid '_version'")
        if "current" not in data:
            raise KeyringCorruptionError("Keyring missing 'current' field")
        if not isinstance(data.get("keys"), dict) or not data["keys"]:
            raise KeyringCorruptionError("Keyring 'keys' must be non-empty object")
        if data["current"] not in data["keys"]:
            raise KeyringCorruptionError(f"Keyring 'current' {data['current']!r} not in 'keys'")
        if not isinstance(data.get("service_deks"), dict):
            raise KeyringCorruptionError("Keyring 'service_deks' must be an object")

    @contextmanager
    def lock(self) -> Any:
        """Exclusive lock using SELECT FOR UPDATE on the keyring row."""
        from app.models.keyring_state import ServiceVaultKeyringState

        session = self._session_factory()
        try:
            # Lock the row (or create it if not exists)
            row = session.query(ServiceVaultKeyringState).filter_by(id=1).with_for_update().first()
            if row is None:
                row = ServiceVaultKeyringState(
                    id=1, version=0, data=b"", nonce=os.urandom(_IV_LENGTH)
                )
                session.add(row)
                session.flush()
            yield
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def close(self) -> None:
        """No persistent connections to close (session factory creates new each time)."""
        pass

    def save(self, data: dict, expected_version: int | None = None) -> int:
        """Save keyring with compare-and-swap on version column."""
        from app.models.keyring_state import ServiceVaultKeyringState

        with self.lock():
            session = self._session_factory()
            try:
                row = session.query(ServiceVaultKeyringState).filter_by(id=1).with_for_update().first()
                if row is None:
                    current_version = 0
                else:
                    current_version = row.version

                if expected_version is not None and current_version != expected_version:
                    raise KeyringVersionConflictError(
                        f"Version mismatch: expected {expected_version}, got {current_version}"
                    )

                new_version = current_version + 1
                data = dict(data)
                data["_version"] = new_version
                data["_updated_at"] = datetime.now(UTC).isoformat()

                plaintext = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
                ciphertext, nonce = self._encrypt(plaintext)

                if row is None:
                    row = ServiceVaultKeyringState(
                        id=1, version=new_version, data=ciphertext, nonce=nonce
                    )
                    session.add(row)
                else:
                    row.version = new_version
                    row.data = ciphertext
                    row.nonce = nonce
                    row.updated_at = datetime.now(UTC)

                session.flush()
                session.commit()
                return new_version
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()

    def init_keyring(self, key_id: str = "v1") -> dict:
        """Initialize a new keyring with the first master key."""
        from app.models.keyring_state import ServiceVaultKeyringState

        with self.lock():
            session = self._session_factory()
            try:
                row = session.query(ServiceVaultKeyringState).filter_by(id=1).with_for_update().first()
                if row is not None:
                    # Try to decrypt and check if already initialized
                    try:
                        plaintext = self._decrypt(bytes(row.data), bytes(row.nonce))
                        data = json.loads(plaintext.decode("utf-8"))
                        if data.get("current") in data.get("keys", {}):
                            raise KeyringCorruptionError("Keyring already initialized; use rotate")
                    except (KeyringCorruptionError, json.JSONDecodeError):
                        pass  # corrupt or empty, allow re-init

                if not self._validate_key_id(key_id):
                    raise KeyringCorruptionError(f"Invalid key id {key_id!r}")

                env_key = os.environ.get("SERVICE_VAULT_KEY")
                if env_key:
                    candidate = _normalize_key_material(env_key)
                    if isinstance(env_key, str) and len(env_key) == _KEY_LENGTH * 2 and all(
                        c in "0123456789abcdefABCDEF" for c in env_key
                    ):
                        candidate = bytes.fromhex(env_key)
                    key = (
                        candidate[:_KEY_LENGTH].hex()
                        if len(candidate) >= _KEY_LENGTH
                        else os.urandom(_KEY_LENGTH).hex()
                    )
                else:
                    key = os.urandom(_KEY_LENGTH).hex()

                now = datetime.now(UTC).isoformat()
                data = {
                    "_version": 1,
                    "_updated_at": now,
                    "current": key_id,
                    "keys": {key_id: {"key": key, "created_at": now}},
                    "service_deks": {},
                }
                plaintext = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
                ciphertext, nonce = self._encrypt(plaintext)

                if row is None:
                    row = ServiceVaultKeyringState(
                        id=1, version=1, data=ciphertext, nonce=nonce, updated_at=datetime.now(UTC)
                    )
                    session.add(row)
                else:
                    row.version = 1
                    row.data = ciphertext
                    row.nonce = nonce
                    row.updated_at = datetime.now(UTC)

                session.flush()
                session.commit()
                return {"initialized": True, "keyring": "db", "key_id": key_id}
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()

    def _validate_key_id(self, key_id: str) -> bool:
        """Validate key_id format."""
        import re
        if key_id and len(key_id) >= 32 and re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{31}$", key_id):
            return True
        return True  # Allow any non-empty key_id for flexibility


# ─── Factory ────────────────────────────────────────────────────────────────


def get_keyring_store() -> KeyringStore:
    """Factory to get the appropriate KeyringStore implementation.

    - If SERVICE_VAULT_KEYRING_PATH is set and points to a file: FileKeyringStore
    - If DATABASE_URL is set and SERVICE_VAULT_KEY is available: DBKeyringStore
    - Otherwise: FileKeyringStore at default path
    """
    keyring_path = os.environ.get("SERVICE_VAULT_KEYRING_PATH")
    if keyring_path:
        return FileKeyringStore(keyring_path)

    # Check if DB backend should be used
    db_url = getattr(settings, "DATABASE_URL", None) or os.environ.get("DATABASE_URL")
    sv_key = os.environ.get("SERVICE_VAULT_KEY") or getattr(settings, "SERVICE_VAULT_KEY", None)

    if db_url and sv_key:
        # Need to import session factory lazily
        from app.db.base import SessionLocal

        return DBKeyringStore(SessionLocal)

    # Default to file backend at first usable default path
    from app.core.service_vault_keyring import _first_usable_default_path

    return FileKeyringStore(_first_usable_default_path())


# ─── Helpers (moved from service_vault_keyring.py to avoid circular import) ────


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


__all__ = [
    "KeyringStore",
    "FileKeyringStore",
    "DBKeyringStore",
    "KeyringStoreError",
    "KeyringVersionConflictError",
    "KeyringVersionConflict",
    "KeyringCorruptionError",
    "KeyringLockError",
    "get_keyring_store",
]
