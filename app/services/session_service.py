"""Bearer-session revocation and inactivity timeout (R7 / #51).

sysPass PHP keeps server-side PHP sessions: logout destroys the session and
``session_timeout`` expires it after inactivity. pySysPass issues JWTs, so the
same guarantees come from three mechanisms:

* Credential fingerprint: every token carries ``sfp``, an HMAC of the user's
  current login password hash. Any password change or reset, whether made by
  pySysPass or PHP, invalidates every token issued before it.
* Authoritative revocation state: revoked token IDs (logout, refresh) and
  per-user / global "not before" stamps live in the shared ``sessions``
  database table (ADR-0009 §5, ADR-0016 §12). Every worker and replica reads
  the same rows, so revocation is immediate across processes. The transitional
  ``data/sessions.json`` file is imported once and then archived. This is
  deployment state, not PHP data, and may be dropped safely (dropping it only
  forgets revocations of still-unexpired tokens).
* Inactivity timeout: tokens expire ``session_timeout`` seconds after issue
  (PHP default 300). The SPA refreshes only after real user input, so polling
  does not keep an idle session alive. Refreshes cannot extend a session past
  ``MAX_SESSION_SECONDS`` from the original login.

The session store fails closed: if the database is unavailable, every request
is rejected rather than falling back to stateless JWT validation (ADR-0009 §11).

Changing ``SECRET_KEY`` invalidates every token. Changing ``ENCRYPTION_KEY``
leaves tokens valid but makes their embedded vault key unreadable, which the
API treats as a missing master password.
"""
import hashlib
import hmac
import json
import secrets
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, Optional

from sqlalchemy.exc import IntegrityError

from app.core.config import BASE_DIR, settings
from app.models.session import Session as SessionRecord

DEFAULT_SESSION_TIMEOUT = 300
ALL_USERS = "*"
MIN_SESSION_TIMEOUT = 60
MAX_SESSION_SECONDS = 24 * 3600

LEGACY_MARKER = "__legacy_sessions_json_imported__"


class SessionStoreUnavailableError(RuntimeError):
    """The authoritative session backend could not be reached (fail closed)."""


def _store_path() -> Path:
    """Path of the transitional file, kept as the legacy import source.

    ``app/core/service_vault_key.py`` uses its parent as the deployment data
    directory, so the attribute remains part of the store's public surface.
    """
    return BASE_DIR / "data" / "sessions.json"


def _default_session_factory():
    from app.db.base import SessionLocal

    return SessionLocal()


def session_fingerprint(user) -> str:
    password = user.password or b""
    if isinstance(password, str):
        password = password.encode("utf-8")
    message = b"sfp-v1|" + str(user.id).encode() + b"|" + password
    return hmac.new(settings.SECRET_KEY.encode(), message, hashlib.sha256).hexdigest()


def new_session_id() -> str:
    return secrets.token_urlsafe(18)


def resolve_session_timeout(db, user_id: Optional[int] = None, client_ip: Optional[str] = None) -> int:
    """Effective inactivity timeout in seconds, like PHP Init::getSessionLifeTime().

    A ``session.timeout`` item preset for the user wins when the client address
    is inside its network; otherwise the global ``session_timeout`` applies.
    """
    from app.services.config_service import ConfigService

    value = None
    if user_id is not None and client_ip:
        from app.core.php_item_presets import address_matches
        from app.services.item_preset_service import ItemPresetService

        preset = ItemPresetService(db).get_for_user("session.timeout", user_id)
        if preset and address_matches(client_ip, preset.data.get("address"), preset.data.get("mask")):
            value = int(preset.data.get("timeout") or 0) or None
    try:
        value = value or int(ConfigService(db).get("session_timeout") or DEFAULT_SESSION_TIMEOUT)
    except (TypeError, ValueError):
        value = DEFAULT_SESSION_TIMEOUT
    if value <= 0:
        value = DEFAULT_SESSION_TIMEOUT
    return max(MIN_SESSION_TIMEOUT, min(value, MAX_SESSION_SECONDS))


class SessionStore:
    """Authoritative revocation state in the shared ``sessions`` table.

    A short-lived SQLAlchemy session is opened per operation, which keeps the
    module-level singleton usable from request dependencies and from CLI
    scripts without threading a ``db`` argument through every caller. Inject
    ``session_factory`` to point the store at a different database (tests use
    the in-memory suite engine).
    """

    def __init__(
        self,
        path: Optional[Path] = None,
        session_factory: Optional[Callable] = None,
    ):
        self.path = path or _store_path()
        self._session_factory = session_factory or _default_session_factory
        self._legacy_checked = False

    @contextmanager
    def _connection(self) -> Iterator:
        db = self._session_factory()
        try:
            self._import_legacy(db)
            yield db
        finally:
            db.close()

    # -- one-time migration from the transitional JSON file -----------------

    def _import_legacy(self, db) -> None:
        """Import ``sessions.json`` once, then archive it (ADR-0016 §12)."""
        if self._legacy_checked:
            return
        self._legacy_checked = True

        path = Path(self.path)
        if not path.exists():
            return
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            # A corrupt transitional file must not lock anyone out; the new
            # authoritative store starts empty and remains usable.
            return

        if db.query(SessionRecord).filter_by(session_id=LEGACY_MARKER).first() is not None:
            return

        now = time.time()
        rows = []
        for jti, expiry in dict(document.get("revoked") or {}).items():
            exp = float(expiry)
            if exp > now:
                rows.append(SessionRecord(
                    session_id=str(jti),
                    scope="token",
                    authenticated_until=exp,
                    revoked=True,
                    revoked_until=exp,
                    created_at=now,
                ))

        for user_id, stamp_value in dict(document.get("not_before") or {}).items():
            stamp = float(stamp_value)
            if stamp <= now - MAX_SESSION_SECONDS:
                continue
            is_global = str(user_id) == ALL_USERS
            rows.append(SessionRecord(
                session_id=ALL_USERS if is_global else f"user:{user_id}",
                user_id=None if is_global else int(user_id) if str(user_id).isdigit() else None,
                scope="global" if is_global else "user",
                not_before=stamp,
                revoked=True,
                revoked_until=stamp + MAX_SESSION_SECONDS,
                created_at=now,
            ))

        rows.append(SessionRecord(
            session_id=LEGACY_MARKER,
            scope="meta",
            revoked=False,
            created_at=now,
        ))

        try:
            db.add_all(rows)
            db.commit()
        except IntegrityError:
            # Another worker imported concurrently; its rows win.
            db.rollback()
            return

        # Archive, never delete, so the migration is auditable and reversible.
        try:
            path.replace(Path(str(path) + ".migrated"))
        except OSError:
            pass

    # -- row helpers --------------------------------------------------------

    @staticmethod
    def _prune(db, now: float) -> int:
        return db.query(SessionRecord).filter(
            SessionRecord.revoked_until.isnot(None),
            SessionRecord.revoked_until <= now,
        ).delete(synchronize_session=False)

    @staticmethod
    def _upsert(db, session_id: str, scope: str, **fields) -> None:
        now = time.time()
        row = db.query(SessionRecord).filter_by(session_id=session_id).first()
        if row is None:
            db.add(SessionRecord(session_id=session_id, scope=scope, created_at=now, **fields))
        else:
            row.scope = scope
            for key, value in fields.items():
                setattr(row, key, value)
        SessionStore._prune(db, now)
        db.commit()

    # -- public API (unchanged for all callers) -----------------------------

    def revoke_token(self, jti: str, expires_at: float) -> None:
        exp = float(expires_at)
        if exp <= time.time():
            return  # already unusable; nothing to remember
        try:
            with self._connection() as db:
                self._upsert(
                    db,
                    str(jti),
                    "token",
                    authenticated_until=exp,
                    revoked=True,
                    revoked_until=exp,
                )
        except SessionStoreUnavailableError:
            raise
        except Exception as exc:
            raise SessionStoreUnavailableError("session backend unavailable while revoking token") from exc

    def revoke_user(self, user_id: int, before: Optional[float] = None) -> None:
        stamp = time.time() if before is None else float(before)
        is_global = str(user_id) == ALL_USERS
        session_id = ALL_USERS if is_global else f"user:{user_id}"
        fields = {
            "user_id": None if is_global else int(user_id),
            "not_before": stamp,
            "revoked": True,
            "revoked_until": stamp + MAX_SESSION_SECONDS,
        }
        try:
            with self._connection() as db:
                self._upsert(db, session_id, "global" if is_global else "user", **fields)
        except SessionStoreUnavailableError:
            raise
        except Exception as exc:
            raise SessionStoreUnavailableError("session backend unavailable while revoking user") from exc

    def revoke_all(self, before: Optional[float] = None) -> None:
        """End every session, e.g. after the vault master password changes."""
        self.revoke_user(ALL_USERS, before)

    def is_revoked(self, payload: dict) -> bool:
        jti = payload.get("jti")
        issued = float(payload.get("iat", 0))
        user_id = str(payload.get("user_id"))
        try:
            with self._connection() as db:
                if jti and db.query(SessionRecord).filter(
                    SessionRecord.session_id == str(jti),
                    SessionRecord.scope == "token",
                ).first() is not None:
                    return True
                bulk = db.query(SessionRecord).filter(SessionRecord.scope.in_(("user", "global"))).all()
                for row in bulk:
                    if row.not_before is None:
                        continue
                    if row.scope == "global" or str(row.user_id) == user_id:
                        if issued < row.not_before:
                            return True
                return False
        except SessionStoreUnavailableError:
            raise
        except Exception as exc:
            raise SessionStoreUnavailableError("session backend unavailable while validating session") from exc

    def prune(self) -> int:
        """Remove expired revocation records; returns the number deleted."""
        now = time.time()
        try:
            with self._connection() as db:
                removed = self._prune(db, now)
                db.commit()
                return removed
        except SessionStoreUnavailableError:
            raise
        except Exception as exc:
            raise SessionStoreUnavailableError("session backend unavailable while pruning sessions") from exc


session_store = SessionStore()


def rotate_user_sessions(db, user, current_user: Optional[dict] = None) -> Optional[str]:
    """Revoke all of ``user``'s sessions; return a fresh token for the caller.

    Used for security-relevant changes (2FA enrollment, own password change)
    so other browsers lose access while the acting session continues.
    """
    from app.services.auth_service import issue_session_token

    session_store.revoke_user(user.id)
    session = (current_user or {}).get("session")
    if not session or current_user.get("id") != user.id:
        return None
    return issue_session_token(
        user,
        master_pass=current_user.get("master_pass"),
        timeout_seconds=resolve_session_timeout(db),
        auth_time=session["auth_time"],
    )
