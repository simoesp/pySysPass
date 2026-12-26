"""Centralized FastAPI dependencies for auth and role checks."""
import hmac
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.db.base import get_db
from app.services.auth_service import decode_token
from app.services.runtime_policy import get_policy
from app.services.session_service import session_fingerprint, session_store
from app.models.account import User

security = HTTPBearer()

# PHP AuthToken actionId → REST routes the token may call. Route templates
# are matched against the resolved FastAPI route, so path params are safe.
# Profile permissions and object ACLs of the token's user still apply.
API_TOKEN_SCOPES: dict[int, set[tuple[str, str]]] = {
    3: {  # Account Search
        ("GET", "/api/v1/accounts"),
        ("GET", "/api/v1/accounts/search"),
        ("GET", "/api/v1/accounts/count"),
    },
    8: {  # Account View (includes search)
        ("GET", "/api/v1/accounts"),
        ("GET", "/api/v1/accounts/search"),
        ("GET", "/api/v1/accounts/count"),
        ("GET", "/api/v1/accounts/{account_id}"),
    },
    4: {  # Account View Password
        ("GET", "/api/v1/accounts"),
        ("GET", "/api/v1/accounts/search"),
        ("GET", "/api/v1/accounts/count"),
        ("GET", "/api/v1/accounts/{account_id}"),
        ("GET", "/api/v1/accounts/{account_id}/password"),
    },
    5: {("POST", "/api/v1/accounts")},                     # Account Add
    6: {("PUT", "/api/v1/accounts/{account_id}")},         # Account Edit
    7: {("DELETE", "/api/v1/accounts/{account_id}")},      # Account Delete
    102: {("GET", "/api/v1/categories"), ("GET", "/api/v1/categories/{category_id}")},
    103: {("POST", "/api/v1/categories")},
    104: {("PUT", "/api/v1/categories/{category_id}")},
    106: {("DELETE", "/api/v1/categories/{category_id}")},
    202: {("GET", "/api/v1/clients"), ("GET", "/api/v1/clients/{client_id}")},
    203: {("POST", "/api/v1/clients")},
    204: {("PUT", "/api/v1/clients/{client_id}")},
    205: {("DELETE", "/api/v1/clients/{client_id}")},
    206: {("GET", "/api/v1/clients"), ("GET", "/api/v1/clients/{client_id}")},
    302: {("GET", "/api/v1/tags"), ("GET", "/api/v1/tags/{tag_id}")},
    304: {("POST", "/api/v1/tags")},
    305: {("PUT", "/api/v1/tags/{tag_id}")},
    306: {("DELETE", "/api/v1/tags/{tag_id}")},
    802: {("GET", "/api/v1/auth-tokens")},                 # API Token Search
}


MAINTENANCE_DETAIL = {
    "code": "MAINTENANCE",
    "message": "sysPass is in maintenance mode. Try again later.",
}


def enforce_maintenance(db: Session, user=None) -> None:
    """Refuse access while maintenance mode is on, except for app admins.

    sysPass PHP serves only the maintenance task's lock holder; pySysPass
    exempts application administrators instead so maintenance can be
    switched off from the UI.
    """
    if user is not None and user.isAdminApp:
        return
    if get_policy(db).maintenance:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=MAINTENANCE_DETAIL)


def reject_during_maintenance(db: Session = Depends(get_db)) -> None:
    """Dependency for unauthenticated entry points (links, resets, sign-up)."""
    enforce_maintenance(db)


def _resolve_api_token(db: Session, token_value: str, request: Request) -> dict:
    """Authenticate a sysPass API token and enforce its action scope."""
    from app.models.account import AuthToken, User

    # sysPass tokens are 64 hex chars; a non-ASCII bearer value is never a
    # valid token — reject cleanly instead of raising on .encode("ascii").
    try:
        candidates = [token_value, token_value.encode("ascii")]
    except UnicodeEncodeError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    row = db.query(AuthToken).filter(AuthToken.token.in_(candidates)).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    route = request.scope.get("route")
    template = getattr(route, "path", request.url.path)
    # FastAPI >= 0.139 resolves nested router paths without the mount
    # prefix; accept the template with and without /api/v1.
    candidates = {template, request.url.path}
    if not template.startswith("/api/"):
        candidates.add("/api/v1" + template)
    allowed = API_TOKEN_SCOPES.get(row.actionId, set())
    if not any((request.method, path) in allowed for path in candidates):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This API token is not authorized for this action",
        )

    user = db.query(User).filter(User.id == row.userId).first()
    if user is None or not user.isUserEnabled:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    enforce_maintenance(db, user)

    return {
        "id": user.id,
        "username": user.username,
        # API tokens carry no vault here, so PHP-encrypted account passwords
        # cannot be decrypted through them.
        "master_pass": None,
        "is_admin": bool(user.isAdminApp),
        "is_admin_app": bool(user.isAdminApp),
        "is_admin_acc": bool(user.isAdminAcc),
        "auth_method": "api_token",
    }


def _service_route_scopes(request: Request) -> Optional[list[str]]:
    """Per-route service-token scope requirements (ADR-0010 §4, SEC-P4).

    Establishing the vault context (``POST /auth``) and reading vault material
    (``GET /vault/{id}/password``) are credential disclosures, so they require
    the ``read`` scope. The check runs inside the bearer-resolution dependency
    — before the route handler, and therefore before any vault material is
    touched. Other service-account routes carry no scope requirement here
    (admin routes are gated by ``require_admin`` instead).
    """
    route = request.scope.get("route")
    template = getattr(route, "path", request.url.path)
    if not template.startswith("/api/"):
        template = "/api/v1" + template
    if template.startswith("/api/v1/service-accounts"):
        if request.method == "POST" and template.endswith("/auth"):
            return ["read"]
        if request.method == "GET" and "/vault/" in template and template.endswith("/password"):
            return ["read"]
    return None


def _resolve_service_token(db: Session, token_value: str, request: Request) -> dict:
    """Authenticate a service account token and return its service context.

    Service tokens (ADR-0010 §2) are server-random 256-bit credentials,
    stored bcrypt-hashed in service_auth_tokens. They are distinct from
    human JWTs and API tokens: no master password, no MFA, no vault unlock
    (ADR-0012 T-API-02). Unknown/revoked/expired tokens fail closed with 401;
    scope denials with 403. The token is never interpreted as a JWT.
    """
    from app.services import (
        ServiceIdentityDisabledError,
        ServiceTokenContext,
        ServiceTokenExpiredError,
        ServiceTokenInvalidError,
        ServiceTokenRevokedError,
        ServiceTokenScopeDeniedError,
        ServiceTokenService,
        ServiceVaultError,
    )
    from app.services.audit_service import AuditService
    from app.models.audit import AuditEventType, AuditResult, AuditSeverity, AuditResourceType

    audit = AuditService(db)

    try:
        service_token_service = ServiceTokenService(db)
        token_ctx: ServiceTokenContext = service_token_service.validate_service_token(
            token_value,
            required_scopes=_service_route_scopes(request),
        )
    except ServiceTokenInvalidError:
        # ADR-0011 §7: failed service-token auth is audited.
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.ERROR.value,
            actor_username="service:unknown",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name="unknown",
            operation_action="auth",
            error_message="Invalid service token",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid service token")
    except ServiceTokenRevokedError:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.ERROR.value,
            actor_username="service:unknown",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name="unknown",
            operation_action="auth",
            error_message="Service token revoked",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service token revoked")
    except ServiceTokenExpiredError:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.ERROR.value,
            actor_username="service:unknown",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name="unknown",
            operation_action="auth",
            error_message="Service token expired",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service token expired")
    except ServiceTokenScopeDeniedError as exc:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.DENIED.value,
            actor_username="service:unknown",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name="unknown",
            operation_action="auth",
            error_message=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ServiceIdentityDisabledError:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.ERROR.value,
            actor_username="service:unknown",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name="unknown",
            operation_action="auth",
            error_message="Service identity disabled or revoked",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Service identity disabled or revoked",
        )
    except ServiceVaultError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Vault error: {exc}")

    # Service accounts do not inherit admin privileges from creators (ADR-0010)
    return {
        "id": 0,  # No user row: this is a service principal
        "username": f"service:{token_ctx.service_id}",
        "master_pass": None,
        "is_admin": False,
        "is_admin_app": False,
        "is_admin_acc": False,
        "auth_method": "service_token",
        "service_id": token_ctx.service_id,
        "service_scopes": token_ctx.scopes,
        "service_restrictions": token_ctx.resource_restrictions,
    }


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> dict:
    """Resolve the current principal from JWT, sysPass API token, or service token.

    Priority: JWT -> sysPass API token -> service token (ADR-0018 §2).
    A bearer that fails one resolver falls through to the next only when it
    was *not recognized* (401); a recognized credential that is denied
    (403) keeps its 403. Service tokens never carry a master password, MFA
    or vault unlock (ADR-0010, ADR-0012 T-API-02).
    """
    payload = decode_token(credentials.credentials)
    if not payload:
        # Not a JWT — try it as a sysPass API token
        try:
            return _resolve_api_token(db, credentials.credentials, request)
        except HTTPException as exc:
            # A genuine API token whose action scope denies this route (403)
            # must not be misattributed to the service-token path; only an
            # unknown/invalid bearer (401) falls through to service-token
            # resolution (ADR-0018 §2, ADR-0010 §2).
            if exc.status_code != status.HTTP_401_UNAUTHORIZED:
                raise
            # Not a sysPass API token — try service token
            return _resolve_service_token(db, credentials.credentials, request)

    # JWT path
    user_id = payload.get("user_id")
    if not isinstance(user_id, int) or isinstance(user_id, bool):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    # Emergency tokens (ADR-0014): user_id points to EmergencyCredentials, not User.
    # Check the is_emergency flag and resolve against the emergency table.
    if payload.get("is_emergency"):
        from app.models.account import EmergencyCredentials
        from app.services.emergency_auth import emergency_session_fingerprint, is_active as emergency_is_active

        # Emergency sessions are tied to mode lifetime: if the flag file is
        # gone (deactivated), the session is invalid even if the JWT hasn't expired.
        if not emergency_is_active():
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Emergency mode deactivated")

        cred = db.query(EmergencyCredentials).filter(EmergencyCredentials.id == user_id).first()
        if cred is None or not cred.enabled:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

        # Verify session fingerprint and revocation
        fingerprint = payload.get("sfp")
        if (
            not isinstance(fingerprint, str)
            or not payload.get("jti")
            or not hmac.compare_digest(fingerprint, emergency_session_fingerprint(cred))
            or session_store.is_revoked(payload)
        ):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked")

        return {
            "id": cred.id,
            "username": cred.username,
            "master_pass": None,  # Emergency sessions have no vault access
            "is_admin": False,
            "is_admin_app": False,
            "is_admin_acc": False,
            "is_emergency": True,
            "session": {
                "jti": payload["jti"],
                "exp": payload.get("exp"),
                "auth_time": payload.get("auth_time", payload.get("iat")),
            },
        }

    # Regular User JWT
    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.isUserEnabled:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    # Sessions end on logout, credential change, or explicit revocation, not
    # only at expiry (sysPass PHP destroys the server-side session).
    fingerprint = payload.get("sfp")
    if (
        not isinstance(fingerprint, str)
        or not payload.get("jti")
        or not hmac.compare_digest(fingerprint, session_fingerprint(user))
        or session_store.is_revoked(payload)
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked")
    enforce_maintenance(db, user)
    return {
        "id": user.id,
        "username": user.username,
        "master_pass": payload.get("master_pass"),
        "is_admin": bool(user.isAdminApp),
        "is_admin_app": bool(user.isAdminApp),
        "is_admin_acc": bool(user.isAdminAcc),
        "session": {
            "jti": payload["jti"],
            "exp": payload.get("exp"),
            "auth_time": payload.get("auth_time", payload.get("iat")),
        },
    }


def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if not current_user.get("is_admin_app"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user


def require_admin_or_service(
    current_user: dict = Depends(get_current_user),
) -> dict:
    """Require admin privileges OR a valid service token.

    Used by endpoints that serve both admin UI and service workloads
    (e.g. vault password retrieval, ADR-0010 §6 / ADR-0018 §3).
    """
    if not current_user.get("is_admin_app") and current_user.get("auth_method") != "service_token":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges or service token required",
        )
    return current_user


def require_service_token(
    current_user: dict = Depends(get_current_user),
) -> dict:
    """Require a valid service token (not JWT or API token)."""
    if current_user.get("auth_method") != "service_token":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Service token required",
        )
    return current_user


def require_service_scope(scope: str):
    """Dependency that requires a service token with the given scope."""
    def _dep(current_user: dict = Depends(require_service_token)) -> dict:
        service_scopes = current_user.get("service_scopes", [])
        if scope not in service_scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Service token lacks required scope: {scope}",
            )
        return current_user
    _dep.__name__ = f"require_service_scope_{scope}"
    return _dep


def _profile_permissions(db: Session, user_id: int) -> dict[str, bool]:
    from app.models.account import User
    from app.services.user_profile_service import UserProfileService

    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.userProfileId:
        return {}
    profile = UserProfileService(db).get_user_profile(user.userProfileId)
    return profile["permissions"].model_dump() if profile else {}


def has_permissions(
    current_user: dict,
    db: Session,
    keys: tuple[str, ...],
    *,
    require_all: bool = False,
    account_admin: bool = False,
) -> bool:
    """Apply PHP's profile gate before an object-level ACL decision."""
    if current_user.get("is_admin_app"):
        return True
    if account_admin and current_user.get("is_admin_acc"):
        return True
    # Service tokens never have profile permissions
    if current_user.get("auth_method") == "service_token":
        return False
    permissions = _profile_permissions(db, current_user["id"])
    checks = (bool(permissions.get(key, False)) for key in keys)
    return all(checks) if require_all else any(checks)


def enforce_permissions(
    current_user: dict,
    db: Session,
    *keys: str,
    require_all: bool = False,
    account_admin: bool = False,
) -> dict:
    if has_permissions(
        current_user,
        db,
        tuple(keys),
        require_all=require_all,
        account_admin=account_admin,
    ):
        return current_user
    mode = " and ".join(keys) if require_all else " or ".join(keys)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Your profile does not grant '{mode}' permission",
    )


def require_any_permission(*keys: str, account_admin: bool = False):
    def _dep(
        current_user: dict = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> dict:
        return enforce_permissions(
            current_user, db, *keys, account_admin=account_admin
        )

    _dep.__name__ = f"require_any_permission_{'_or_'.join(keys)}"
    return _dep


def require_all_permissions(*keys: str, account_admin: bool = False):
    def _dep(
        current_user: dict = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> dict:
        return enforce_permissions(
            current_user, db, *keys, require_all=True, account_admin=account_admin
        )

    _dep.__name__ = f"require_all_permissions_{'_and_'.join(keys)}"
    return _dep


def require_permission(key: str):
    """Return a FastAPI dependency that passes admins through and otherwise checks
    that the caller's profile grants the named ProfilePermissions flag."""
    def _dep(
        current_user: dict = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> dict:
        return enforce_permissions(current_user, db, key)
    # Give FastAPI a stable identity so it can deduplicate the dependency.
    _dep.__name__ = f"require_permission_{key}"
    return _dep
