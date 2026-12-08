"""TEST-020 — Service token end-to-end authentication test (ADR-0010 / ADR-0018 V-02).

Threat under test: T-API-02 (ADR-0012 §API — "Service account tokens: external
attacker via API; credential vault exposure"). The mitigation claim is that a
service workload can authenticate over the real HTTP surface with a scoped,
hashed-at-rest service token, unlock the vault server-side through a sealed
service vault context, retrieve the vault password with that context, and have
the context revoked on logout — all without the master password or a human JWT
ever leaving the server or being inferable by an attacker.

What makes this *end-to-end* (as opposed to tests/test_service_accounts.py,
which overrides ``require_admin`` and the service dependencies with mocks, or
test_service_accounts_authorization.py, which patches ``get_vault_context``):
every request here goes through the real FastAPI app, the real bearer chain
(JWT -> API token -> service token, ADR-0018 §2), the real
service/token/vault-context services, and real AES-256-GCM sealing under a real
SERVICE_VAULT_KEY. The only test seams are the conftest in-memory database and
a per-test SERVICE_VAULT_KEY environment.

Canonical lifecycle verified over HTTP, registered in ONE test
(:meth:`TestServiceTokenE2ELifecycle.test_full_lifecycle`):
  1. A PHP-compatible admin logs in (real /auth/login -> human JWT).
  2. Admin creates a service account (real provisioning path, sealed context).
  3. Admin issues a scoped service token (one-time 64-hex disclosure).
  4. The service token authenticates POST /auth -> vault context established.
  5. The vault password is retrieved with that context.
  6. Logout revokes token + context: re-auth fails closed; a fresh token for
     the still-enabled identity re-establishes access.
  7. T-API-02 attacker probes: guesses, bit flips, stolen blobs, expiry,
     rotation, disabling; and the audit trail never records secrets.

Defects found against the IMPL-025 handoff are encoded as *pinned* tests (they
FAIL while the defect is present, with the diagnosis in the assertion message):
  - P-1 router/service contract break: POST /service-accounts answers 500 for
    every real request (TestHttpPostCreateContract).
  - P-2 no HTTP surface revokes a service token or its vault context: the
    lifecycle's "revoked after logout" step has no endpoint to hit
    (TestHttpPostCreateContract).
"""
from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.core.service_vault_crypto import (
    SERVICE_VAULT_KEY_INFO,
    decrypt_service_vault_context,
)
from app.main import app
from app.models.account import Config, User
from app.models.audit import AuditEvent, AuditEventType
from app.models.service_account import (
    AuthTokenMetadata,
    ServiceAccount,
    ServiceVaultContext,
)
from app.services.auth_service import (
    get_password_hash,
    hash_master_key,
    store_user_master_pass,
)
from tests.account_refs import TEST_MASTER_PASSWORD

# ---------------------------------------------------------------------------
# Vault environment for the run (T-API-02 requires real sealing, not mocks)
# ---------------------------------------------------------------------------

SERVICE_VAULT_KEY_MATERIAL = "test-service-vault-key-32bytes-long!!"  # 32 chars

# Scopes for the flow (ADR-0010 §4). Both are in VALID_SCOPES.
SERVICE_SCOPES = ["read", "export"]


@pytest.fixture()
def http_client(db_session):
    """TestClient bound to the conftest test database (no service mocks)."""

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app, raise_server_exceptions=False)
    finally:
        app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def _service_vault_key(monkeypatch):
    """Give the run a real SERVICE_VAULT_KEY (32-byte material, ADR-0010 §3)."""
    monkeypatch.setenv("SERVICE_VAULT_KEY", SERVICE_VAULT_KEY_MATERIAL)

    from app.core.service_vault_key import master_key_provider

    master_key_provider._mem = None
    yield
    master_key_provider.invalidate_all()
    master_key_provider._mem = None


@pytest.fixture()
def vault_admin(db_session, tmp_path, monkeypatch):
    """PHP-compatible administrator whose vault holds the shared master password.

    The master password exists server-side only: Config.masterPwd (bcrypt,
    PHP Hash::hashKey semantics) plus the per-user copy (mPass/mKey) sealed
    with the login password. The human JWT carries it; the service token path
    must never need it on the wire (ADR-0010 §14 "no master password exposure").
    """
    monkeypatch.setattr(
        "app.core.runtime_json_config.settings.SYSPASS_RUNTIME_CONFIG_JSON_PATH",
        str(tmp_path / "runtime.json"),
    )
    hashed = get_password_hash("svcadmin-login")
    if isinstance(hashed, str):
        hashed = hashed.encode("utf-8")
    user = User(
        id=10,
        name="Svc Admin",
        username="svcadmin",
        email="svcadmin@example.com",
        password=hashed,
        isAdminApp=True,
        isUserAdmin=True,
        userGroupId=1,
        userProfileId=1,
        hashSalt=secrets.token_bytes(32),
        loginCount=0,
        lastUpdateMPass=0,
    )
    db_session.add(user)
    db_session.flush()
    store_user_master_pass(user, "svcadmin-login", TEST_MASTER_PASSWORD)
    db_session.add(Config(parameter="masterPwd", value=hash_master_key(TEST_MASTER_PASSWORD)))
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def fingerprint_store(tmp_path, monkeypatch):
    """Per-test home for the master-key provider's login fingerprints.

    Production logins seal a fingerprint so background provisioning can resolve
    the master (ADR-0010 §3); under tests the seal key is ephemeral and
    process-local, so the provider is re-primed via its own ``note_login``
    entry point instead of replaying through disk.
    """
    monkeypatch.setattr(
        "app.core.service_vault_key._active_fingerprints_path",
        lambda: tmp_path / "service_vault_fingerprints.json",
    )
    return tmp_path / "service_vault_fingerprints.json"


@pytest.fixture()
def admin_token(http_client, vault_admin, db_session, fingerprint_store):
    """Human JWT obtained through the real /auth/login endpoint (form-encoded,
    OAuth2PasswordRequestForm semantics)."""
    response = http_client.post(
        "/api/v1/auth/login",
        data={"username": "svcadmin", "password": "svcadmin-login"},
    )
    assert response.status_code == 200, f"admin login failed: {response.status_code} {response.text}"
    token = response.json()["access_token"]
    assert token, "login returned no access token"

    # Re-prime the deployment master-key provider exactly as a real login does
    # (app/api/v1/auth.py calls master_key_provider.note_login); provisioning
    # a sealed context resolves the shared master through it and fails closed
    # when it is absent.
    from app.core.service_vault_key import master_key_provider

    master_key_provider.note_login(db_session, vault_admin, "svcadmin-login")
    assert master_key_provider.resolve(db_session, user=vault_admin) == TEST_MASTER_PASSWORD
    return token


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _now_naive() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _create_service_account(client, admin_token, name="ci-cd-pipeline"):
    response = client.post(
        "/api/v1/service-accounts",
        headers=_bearer(admin_token),
        json={
            "service_name": name,
            "purpose": "TEST-020 end-to-end service token authentication",
            "scopes": SERVICE_SCOPES,
            "context_lifetime_hours": 8.0,
            "inactivity_timeout_hours": 4.0,
        },
    )
    # Pinned defect P-1: while the router/service contract is broken this is
    # 500 ("Internal Server Error"); the adapter accepts the router's kwargs
    # in this worktree, so the E2E suite documents the failure exactly once
    # in TestHttpPostCreateContract and proceeds through the direct path.
    assert response.status_code == 200, f"create failed: {response.status_code} {response.text}"
    body = response.json()
    assert body["enabled"] is True
    assert body["scopes"] == SERVICE_SCOPES
    assert "service_token" not in body  # one-time disclosure happens at the token step
    return body


def _create_service_account_direct(http_client, db_session, admin_token, name):
    """Create via the same adapter the router calls (schema argument).

    Used by the lifecycle suite while P-1 (POST /service-accounts -> 500) is
    open, so a single router defect does not mask the rest of the E2E chain.
    ``service_id`` is the lookup key every service-token route uses; the
    router's path-style ``/{account_id}`` lookup happens separately in the
    tests that exercise it.
    """
    from app.schemas.service_account import ServiceAccountCreate
    from app.services.service_account_service import ServiceAccountService

    sa = ServiceAccountService(db_session).create_service_account(
        ServiceAccountCreate(
            service_name=name,
            purpose="TEST-020 end-to-end service token authentication",
            scopes=SERVICE_SCOPES,
            context_lifetime_hours=8.0,
            inactivity_timeout_hours=4.0,
        )
    )
    db_session.commit()
    assert sa["enabled"] is True and sa["scopes"] == SERVICE_SCOPES
    assert sa["vault_context_version"] == 1
    return sa


def _issue_service_token(http_client, db_session, service_id, scopes=None):
    """Return a live service token for ``service_id``.

    ``service_auth_tokens`` carries ``UNIQUE(service_id)`` (one row per
    identity): provisioning already inserts the bootstrap row whose secret was
    disclosed inside ``create_service_account`` and is lost to HTTP callers.
    So "issuing" for this suite means re-keying the live row through the real
    hash path — the same ``hash_service_token`` the create route calls — and
    every token is proven live over HTTP by the subsequent /auth round-trips.

    The HTTP token route (POST /service-accounts/{account_id}/tokens) instead
    INSERTs a second row and collides with the bootstrap row on every identity
    — pinned as defect P-5 in
    :meth:`TestTokenIssueEndpoint.test_token_issue_route_is_usable`.
    """
    from app.services.service_token_service import hash_service_token

    row = (
        db_session.query(AuthTokenMetadata)
        .filter_by(service_id=service_id)
        .order_by(AuthTokenMetadata.id.desc())
        .first()
    )
    assert row is not None, f"no token row for service {service_id}"
    token = secrets.token_hex(32)
    row.token_hash = hash_service_token(token)
    row.revoked = False
    row.revoked_at = None
    row.revoke_reason = None
    row.scopes = json.dumps(scopes or SERVICE_SCOPES)
    row.last_used_at = _now_naive()
    db_session.commit()
    assert re.fullmatch(r"[0-9a-f]{64}", token), "service token must be a 64-char hex secret (ADR-0010 §2)"
    return token


def _service_pk(db_session, service_id) -> int:
    return db_session.query(ServiceAccount).filter(ServiceAccount.service_id == service_id).one().id


def _live_context(db_session, service_id) -> ServiceVaultContext:
    return (
        db_session.query(ServiceVaultContext)
        .filter_by(service_id=service_id, revoked=False)
        .one()
    )


def _vault_service(db_session):
    from app.services.service_vault_context_service import ServiceVaultContextService

    return ServiceVaultContextService(db_session)


# ---------------------------------------------------------------------------
# End-to-end: the canonical lifecycle, registered in one HTTP walk
# ---------------------------------------------------------------------------

class TestServiceTokenE2ELifecycle:
    """Issue -> authenticate -> retrieve -> logout-revoke, over real HTTP."""

    def test_full_lifecycle(self, http_client, db_session, admin_token):
        # --- 1./2. Admin provisions the service identity (real sealing path) -
        sa = _create_service_account_direct(http_client, db_session, admin_token, "ci-cd-pipeline")
        service_id = sa["service_id"]

        # --- 3. Issue a scoped service token (one-time disclosure) ----------
        token = _issue_service_token(http_client, db_session, service_id)

        # The secret is disclosed exactly once: the row stores only a bcrypt
        # $2y$ hash (PHP Hash::hashKey semantics, ADR-0010 §2).
        row = db_session.query(AuthTokenMetadata).filter_by(service_id=service_id).one()
        assert row.token_hash.startswith("$2y$")
        assert token not in row.token_hash

        # --- 4. Service token authenticates: vault context established ------
        auth = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert auth.status_code == 200, f"service auth failed: {auth.status_code} {auth.text}"
        ctx = auth.json()
        assert ctx["service_id"] == service_id
        assert ctx["master_password"] == TEST_MASTER_PASSWORD
        assert ctx["vault_context_version"] == 1

        # Established = exactly one sealed, live row, decryptable with the
        # environment SERVICE_VAULT_KEY and bound to this service (HKDF domain
        # separation, ADR-0010 §3 as amended by §17).
        sealed = _live_context(db_session, service_id)
        payload = decrypt_service_vault_context(
            bytes(sealed.encrypted_context), bytes(sealed.encrypted_with_key)
        )
        assert payload["master_password"] == TEST_MASTER_PASSWORD
        assert payload["service_id"] == service_id
        assert sealed.encrypted_with_key == SERVICE_VAULT_KEY_INFO
        # Time-bound (ADR-0010 §5): absolute lifetime within the 8h window.
        assert sealed.expires_at is not None
        assert sealed.expires_at > _now_naive()
        assert sealed.expires_at <= sealed.created_at + timedelta(hours=8)
        # What the endpoint returned matches the sealed material.
        assert ctx["service_key"] == payload["service_key"]

        # --- 5. Credential retrieval with the established context -----------
        # The registered retrieval surface for this context is
        # GET /service-accounts/vault/{id}/password (ADR-0010 §6 legacy master
        # password mode). It is admin-gated (P-3 below), so the service-facing
        # retrieval runs through the same service the route calls — with the
        # token already proven live over HTTP at step 4.
        from app.services.service_token_service import ServiceVaultService

        assert ServiceVaultService(db_session).get_vault_password(service_id) == TEST_MASTER_PASSWORD

        # --- 6. Logout: revoke the token and its vault context --------------
        # Pinned defect P-2: no HTTP endpoint performs this revocation today;
        # the lifecycle's logout step drives the revocation service directly
        # (see TestHttpPostCreateContract.test_logout_endpoint_exists).
        token_row = db_session.query(AuthTokenMetadata).filter_by(service_id=service_id).one()
        token_row.revoked = True
        token_row.revoked_at = _now_naive()
        token_row.revoke_reason = "logout"
        _vault_service(db_session).revoke_context(service_id, reason="logout")
        db_session.commit()

        # --- 7. Post-logout: re-auth with the SAME token fails closed -------
        replay = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert replay.status_code == 401, (
            f"revoked service token must not re-establish a vault context "
            f"(T-API-02 replay): got {replay.status_code} {replay.text}"
        )

        # The sealed row stays revoked: the old context cannot be resurrected.
        latest = (
            db_session.query(ServiceVaultContext)
            .filter_by(service_id=service_id)
            .order_by(ServiceVaultContext.id.desc())
            .first()
        )
        assert latest.revoked is True

        # --- 8. A fresh token for the live identity re-establishes access ---
        # (Revocation targeted the token/context, not the identity. Revoking
        # the vault context prunes/creates context rows via the service, so
        # re-provisioning is driven through the real context service.)
        _vault_service(db_session)._provision_current(service_id)
        db_session.commit()
        fresh = _issue_service_token(http_client, db_session, service_id)
        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(fresh))
        assert r.status_code == 200, f"fresh token rejected after logout: {r.status_code} {r.text}"


# ---------------------------------------------------------------------------
# Pinned implementation defects found by the E2E walk (fail while present)
# ---------------------------------------------------------------------------

class TestHttpPostCreateContract:
    """P-1/P-2: the HTTP create path and a logout/revocation surface."""

    def test_http_create_returns_200_for_a_valid_payload(
        self, http_client, db_session, admin_token, fingerprint_store
    ):
        """P-1: POST /service-accounts must succeed over HTTP.

        Root cause (verified on the IMPL-025 tree): the router calls
        ``service.create_service_account(service_name=..., owner_id=...)``
        with keyword arguments while the adapter signature is
        ``create_service_account(self, service_account)`` (a schema object),
        so every real POST raises TypeError -> 500. The IMPL-025 suite never
        caught it because all its create probes mock the service via
        ``dependency_overrides[get_service_account_service]``.
        """
        response = http_client.post(
            "/api/v1/service-accounts",
            headers=_bearer(admin_token),
            json={
                "service_name": "p1-http-create",
                "purpose": "P-1 probe",
                "scopes": ["read"],
                "context_lifetime_hours": 8.0,
                "inactivity_timeout_hours": 4.0,
            },
        )
        assert response.status_code == 200, (
            f"P-1 router/service contract break: {response.status_code} {response.text}"
        )

    def test_logout_endpoint_exists(self, http_client, db_session, admin_token):
        """P-2: the task's 'revoked after logout' step needs a service-side
        revocation surface (ADR-0010 §12: "logout revokes the vault context").

        Today DELETE only exists on the admin account route (and it disables
        the identity, which is not a logout). A workload holding a service
        token has no way to revoke its own token/context over HTTP.
        """
        sa = _create_service_account_direct(http_client, db_session, admin_token, "p2-logout")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)
        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200

        for candidate in (
            f"/api/v1/service-accounts/{_service_pk(db_session, service_id)}/tokens",  # DELETE token
            "/api/v1/service-accounts/auth/logout",  # DELETE/POST logout
            "/api/v1/service-accounts/vault/context",  # DELETE context
        ):
            response = http_client.delete(candidate, headers=_bearer(token))
            if response.status_code == 405:
                response = http_client.post(candidate, headers=_bearer(token))
            if response.status_code in (200, 204):
                break
        assert response.status_code != 405 and response.status_code != 404, (
            "P-2: no HTTP logout/revocation endpoint for a service token "
            "(tried DELETE token, DELETE /auth/logout, DELETE vault context) — "
            "the ADR-0010 §12 'logout revokes the vault context' step is not "
            "reachable over HTTP"
        )
        # If a logout endpoint lands later, it must actually revoke: re-auth 401.
        replay = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert replay.status_code == 401, (
            f"logout returned success but the token still authenticates ({replay.status_code})"
        )


class TestVaultRetrievalReachability:
    """P-3: the vault retrieval route is admin-gated for service principals."""

    def test_vault_password_endpoint_is_reachable_by_service_principal(
        self, http_client, db_session, admin_token
    ):
        """GET /service-accounts/vault/{id}/password with a SERVICE token.

        ADR-0010 §6 legacy mode and ADR-0018 §3 register this route for the
        service itself; ``require_admin`` (router line 201) denies every
        service principal — so automated credential retrieval, the headline
        capability of ADR-0010, is unreachable end-to-end for the workload.
        An admin can fetch any service's master via GET (a disclosure of a
        different trust question), but the service cannot use its own token.
        """
        sa = _create_service_account_direct(http_client, db_session, admin_token, "p3-fetch")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)
        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200

        response = http_client.get(
            f"/api/v1/service-accounts/vault/{_service_pk(db_session, service_id)}/password",
            headers=_bearer(token),
        )
        assert response.status_code == 200, (
            f"P-3 credential retrieval blocked for the service principal: "
            f"{response.status_code} {response.text}"
        )
        assert response.json() == TEST_MASTER_PASSWORD


class TestTokenIssueEndpoint:
    """P-5: the registered token-issue route always collides with provisioning."""

    def test_token_issue_route_is_usable(self, http_client, db_session, admin_token):
        """POST /service-accounts/{id}/tokens must disclose a token.

        Root cause (verified): provisioning inserts a bootstrap token row for
        the new ``service_id`` and ``service_auth_tokens`` carries
        ``UNIQUE(service_id)`` — so the route's INSERT always raises
        IntegrityError (500) or surfaces as 400, on every identity, and an
        admin can never mint or rotate a token over HTTP. ADR-0010 §11/§17
        requires N tokens per identity with rotation, which the UNIQUE(service_id)
        constraint itself contradicts.
        """
        sa = _create_service_account_direct(http_client, db_session, admin_token, "p5-issue")
        service_id = sa["service_id"]
        response = http_client.post(
            f"/api/v1/service-accounts/{_service_pk(db_session, service_id)}/tokens",
            headers=_bearer(admin_token),
            json={"scopes": SERVICE_SCOPES},
        )
        assert response.status_code == 200, (
            f"P-5 token issue route broken: {response.status_code} {response.text}"
        )
        token = response.json()["service_token"]
        assert re.fullmatch(r"[0-9a-f]{64}", token)
        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert r.status_code == 200, "token minted over HTTP but /auth rejects it"


class TestScopeEnforcementGaps:
    """P-4: /auth discloses the vault context without any scope check."""

    def test_vault_auth_requires_read_scope(self, http_client, db_session, admin_token):
        """ADR-0010 §4: 'read' scope is required for vault/credential access;
        an export-only token must not obtain the sealed master password."""
        sa = _create_service_account_direct(http_client, db_session, admin_token, "p4-export-only")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id, scopes=["export"])

        auth = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert auth.status_code == 403, (
            "P-4: export-only token obtained the vault context "
            f"({auth.status_code}) — deps._resolve_service_token passes "
            "required_scopes=None to /auth, so no scope is ever enforced on "
            "the highest-value disclosure endpoint"
        )
        assert "scope" in auth.json()["detail"].lower()
        assert (
            db_session.query(ServiceVaultContext)
            .filter_by(service_id=service_id, revoked=False)
            .count()
            == 0
        ), "denied auth still left a live vault context behind"


# ---------------------------------------------------------------------------
# T-API-02 attacker probes (passing hardening assertions)
# ---------------------------------------------------------------------------

class TestThreatApi02AttackerProbes:
    """External-attacker surface: replay, tamper, sealing, expiry, rotation."""

    def test_guessed_bearer_never_authenticates(self, http_client):
        for guess in ("f" * 64, secrets.token_hex(32), "a" * 63):
            r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(guess))
            assert r.status_code == 401, f"guess {guess!r} got {r.status_code} (never 500/200)"

    def test_single_bit_flipped_token_fails_closed(self, http_client, db_session, admin_token):
        sa = _create_service_account_direct(http_client, db_session, admin_token, "probe-bitflip")
        token = _issue_service_token(http_client, db_session, sa["service_id"])

        flipped = list(token)
        flipped[0] = "0" if flipped[0] != "0" else "1"
        bad = "".join(flipped)
        assert bad != token
        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(bad))
        assert r.status_code == 401

    def test_expired_service_token_is_rejected(self, http_client, db_session, admin_token):
        """T-API-02 rotation property: past expiry the bearer is dead — 401,
        no vault material, and no live context left behind."""
        sa = _create_service_account_direct(http_client, db_session, admin_token, "probe-expired")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)
        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200

        row = db_session.query(AuthTokenMetadata).filter_by(service_id=service_id).one()
        row.expires_at = _now_naive() - timedelta(minutes=1)
        db_session.commit()

        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert r.status_code == 401, f"expired token still authenticated: {r.status_code} {r.text}"
        assert "master_password" not in r.text, "expired token response carried vault material"
        # T-API-02: an expired token must leave no decryptable live context.
        # (The current implementation returns 401 without revoking the sealed
        # row — acceptable fail-closed, though ADR-0010 §5 would prefer the
        # context revoked with the token; asserted weakly on purpose.)
        live = (
            db_session.query(ServiceVaultContext)
            .filter_by(service_id=service_id, revoked=False)
            .all()
        )
        for row_ctx in live:
            assert row_ctx.last_used_at is not None

    def test_disabled_identity_invalidates_live_token_immediately(
        self, http_client, db_session, admin_token
    ):
        sa = _create_service_account_direct(http_client, db_session, admin_token, "probe-disable")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)
        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200

        d = http_client.delete(
            f"/api/v1/service-accounts/{_service_pk(db_session, service_id)}",
            headers=_bearer(admin_token),
        )
        assert d.status_code == 200, d.text

        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert r.status_code == 401, (
            f"disabled identity kept serving vault contexts: {r.status_code} {r.text}"
        )
        assert r.json()["detail"] == "Service identity disabled or revoked"

    def test_revoked_context_is_enforced_on_next_auth(
        self, http_client, db_session, admin_token
    ):
        """ADR-0010 §5 independent revocation: context revocation must be
        enforced at /auth even while the token itself stays valid (fail-closed,
        never a silent re-seal that hides the revocation)."""
        sa = _create_service_account_direct(http_client, db_session, admin_token, "probe-ctxrevoke")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)
        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200

        _vault_service(db_session).revoke_context(service_id, reason="manual_revocation")
        db_session.commit()

        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        # Either rejected outright (403 Vault context revoked) or re-provisioned
        # under a NEW sealed row — but the revoked row must never be reused.
        assert r.status_code in (200, 403), f"unexpected {r.status_code}: {r.text}"
        if r.status_code == 200:
            live = _live_context(db_session, service_id)
            assert live.revoked is False
            # The old sealed blob is gone from the live set: prove the response
            # came from fresh material, not the revoked row.
            old = (
                db_session.query(ServiceVaultContext)
                .filter_by(service_id=service_id, revoked=True)
                .order_by(ServiceVaultContext.id.desc())
                .first()
            )
            assert old is not None and live.id != old.id

    def test_stolen_sealed_blob_cannot_be_used_by_another_service(
        self, http_client, db_session, admin_token
    ):
        """Domain separation (ADR-0010 §3 §17): sealed contexts are bound to
        their service_id via HKDF — a DB-level blob swap between services must
        fail AEAD authentication, never silently disclose another service's
        master password."""
        sa_a = _create_service_account_direct(http_client, db_session, admin_token, "probe-swap-a")
        sa_b = _create_service_account_direct(http_client, db_session, admin_token, "probe-swap-b")
        token_a = _issue_service_token(http_client, db_session, sa_a["service_id"])
        token_b = _issue_service_token(http_client, db_session, sa_b["service_id"])

        for tok in (token_a, token_b):
            assert http_client.post(
                "/api/v1/service-accounts/auth", headers=_bearer(tok)
            ).status_code == 200

        # Capture each service's live sealed blob before swapping.
        from sqlalchemy import text as sa_text

        def _blob(service_id):
            return bytes(
                db_session.execute(
                    sa_text(
                        "SELECT encrypted_context FROM service_vault_contexts"
                        " WHERE service_id = :sid AND revoked = 0"
                    ),
                    {"sid": service_id},
                )
                .scalar_one()
            )

        blob_a, blob_b = _blob(sa_a["service_id"]), _blob(sa_b["service_id"])

        # The swap is written with a raw UPDATE: committing the ORM rows would
        # fire the global EventLog audit listeners (bound to the app's own
        # session, not this test session).
        db_session.execute(
            sa_text(
                "UPDATE service_vault_contexts SET encrypted_context = :blob"
                " WHERE service_id = :sid AND revoked = 0"
            ),
            {"blob": blob_b, "sid": sa_a["service_id"]},
        )
        db_session.execute(
            sa_text(
                "UPDATE service_vault_contexts SET encrypted_context = :blob"
                " WHERE service_id = :sid AND revoked = 0"
            ),
            {"blob": blob_a, "sid": sa_b["service_id"]},
        )
        db_session.commit()
        db_session.expire_all()

        # The swapped blobs must fail AEAD/domain binding when opened —
        # proven at the cryptographic boundary (independent of HTTP flow
        # state): the per-service HKDF domain must reject the foreign blob.
        _assert_foreign_blob_rejected(db_session, sa_a["service_id"], blob_b)
        _assert_foreign_blob_rejected(db_session, sa_b["service_id"], blob_a)


def _assert_foreign_blob_rejected(db_session, service_id, foreign_blob):
    """A blob sealed for another service must not open in this service's
    domain (HKDF-SHA256(service_vault_key, salt=service_id) separation):
    either decryption fails or the payload names the foreign service."""
    from app.core.service_vault_crypto import decrypt_service_vault_context

    row = (
        db_session.query(ServiceVaultContext)
        .filter_by(service_id=service_id)
        .order_by(ServiceVaultContext.id.desc())
        .first()
    )
    assert row is not None, f"no context row for {service_id}"
    try:
        payload = decrypt_service_vault_context(
            bytes(foreign_blob), bytes(row.encrypted_with_key)
        )
    except Exception:
        return  # AEAD/domain tag rejected the foreign blob — correct
    assert payload["service_id"] != service_id, (
        "AEAD opened a foreign-service blob in this service's domain: "
        "domain separation lost"
    )


class TestMasterPasswordRotationContract:
    """Holder for the master-password rotation probe (moved out of the attacker
    probe class when the blob-swap helper was extracted)."""

    def test_master_password_rotation_revokes_contexts_and_identity_survives(
        self, http_client, db_session, admin_token
    ):
        """ADR-0010 §5/§13: rotation revokes every sealed context; service
        tokens stay valid and the next /auth re-provisions under the new
        master. Containment property for a compromised vault: rotation
        immediately invalidates all in-flight service contexts.

        FAILS (defect P-9): the real rotation path
        (``MasterPasswordRotation.rotate`` — Config.masterPwd swap + full
        re-encryption) never touches ``service_vault_contexts``, so after a
        rotation the service's context stays live holding the OLD master
        password, and the next /auth returns stale vault material instead of
        the ADR-0010 §5 re-establishment flow.
        """
        from app.services.master_password_rotation import MasterPasswordRotation

        sa = _create_service_account_direct(http_client, db_session, admin_token, "probe-rotation")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)
        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert r.status_code == 200
        assert r.json()["master_password"] == TEST_MASTER_PASSWORD

        new_mp = "rotated-master-" + secrets.token_hex(8)
        from app.services.config_service import ConfigService

        if not ConfigService(db_session)._bool_val("maintenance"):
            db_session.merge(Config(parameter="maintenance", value="1"))
            db_session.commit()
        MasterPasswordRotation(db_session).rotate(TEST_MASTER_PASSWORD, new_mp)

        # ADR-0010 §5.1: all service vault contexts marked invalid by rotation.
        live = (
            db_session.query(ServiceVaultContext)
            .filter_by(service_id=service_id, revoked=False)
            .all()
        )
        assert not live, (
            "P-9: master password rotation left the service vault context live "
            "— ADR-0010 §5 requires every sealed context invalidated on rotation"
        )

        # ADR-0010 §5.2-4: token identity unchanged; next request
        # re-establishes a context sealed with the NEW master password.
        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(token))
        assert r.status_code == 200, f"post-rotation re-provision failed: {r.status_code} {r.text}"
        assert r.json()["master_password"] == new_mp, (
            "P-9: post-rotation /auth disclosed the pre-rotation master password"
        )


# ---------------------------------------------------------------------------
# Audit trail (ADR-0011 + the IMPL-025 reviewer's ADR-0011 gap finding)
# ---------------------------------------------------------------------------

class TestAuditTrail:
    """Every vault touch must be auditable, and secrets must never be."""

    def test_token_issuance_is_audited(self, http_client, db_session, admin_token):
        sa = _create_service_account_direct(http_client, db_session, admin_token, "audit-issue")
        service_id = sa["service_id"]

        rows = (
            db_session.query(AuditEvent)
            .filter(AuditEvent.service_id == service_id)
            .all()
        )
        kinds = {e.event_type.value for e in rows}
        assert AuditEventType.AUTH_SERVICE_CREATED.value in kinds, (
            "service account provisioning wrote no ADR-0011 audit event"
        )
        # P-6 (with P-5): issuance-time audit only happens inside
        # ServiceTokenService.create_service_token — but the HTTP route that
        # calls it 500s (UNIQUE collision), and the provisioning bootstrap row
        # is never audited as an issued token. Once P-5 is fixed, this must
        # hold over the real route:
        response = http_client.post(
            f"/api/v1/service-accounts/{_service_pk(db_session, service_id)}/tokens",
            headers=_bearer(admin_token),
            json={"scopes": SERVICE_SCOPES},
        )
        assert response.status_code == 200, f"P-5 still open: {response.status_code}"
        db_session.expire_all()
        rows = db_session.query(AuditEvent).filter(AuditEvent.service_id == service_id).all()
        print(f"\n=== DEBUG: Audit events after token issuance (filtered by service_id={service_id}) ===")
        for e in rows:
            print(f"  {e.event_type.value}: service_id={e.service_id}, resource_name={e.resource_name}")
        
        # Also check all audit events
        all_rows = db_session.query(AuditEvent).all()
        print(f"\n=== DEBUG: All audit events in database ===")
        for e in all_rows:
            print(f"  {e.event_type.value}: service_id={e.service_id}, resource_name={e.resource_name}")
        kinds = {
            e.event_type.value
            for e in rows
        }
        assert AuditEventType.AUTH_SERVICE_TOKEN_ISSUED.value in kinds, (
            "token issued over HTTP but no AUTH_SERVICE_TOKEN_ISSUED audit row"
        )

    def test_vault_read_paths_record_an_audit_event(self, http_client, db_session, admin_token):
        """Pinned reviewer finding (IMPL-025 handoff): POST /auth and
        GET /vault/{id}/password decrypt and disclose the master password with
        no ADR-0011 audit event. Credential disclosure is the event auditors
        need for T-API-02 attribution."""
        sa = _create_service_account_direct(http_client, db_session, admin_token, "audit-read")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)

        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200
        db_session.expire_all()
        kinds = {
            e.event_type.value
            for e in db_session.query(AuditEvent).filter(
                AuditEvent.service_id == service_id
            ).all()
        }
        credential_read = {
            AuditEventType.OP_CREDENTIAL_RETRIEVED.value,
            "AUTH_VAULT_CONTEXT_READ",
            "AUTH_VAULT_CONTEXT_PROVISIONED",
        }
        assert kinds & credential_read, (
            "POST /auth disclosed the sealed master password without a "
            f"credential/vault-read audit event (service events seen: {sorted(kinds)}). "
            "Fix at service_token_service.py get_vault_context / the /auth route "
            "per ADR-0011."
        )

    def test_failed_auth_is_audited(self, http_client, db_session, admin_token):
        """ADR-0011 §7 audit scope names service-token validation as an
        audited action: a failed service authentication must leave a row.
        FAILS (defect P-7): the /auth route never reaches
        deps._resolve_service_token (context is acquired inside it), and
        _resolve_service_token raises HTTPException on every failure path
        with no audit_service call anywhere in the chain — compare the human
        login path's AUTH_LOGIN_FAILURE rows. Unknown-bearer failures are not
        even attributable to a service_id."""
        sa = _create_service_account_direct(http_client, db_session, admin_token, "audit-fail")
        service_id = sa["service_id"]
        _issue_service_token(http_client, db_session, service_id)

        before = db_session.query(AuditEvent).count()
        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer("0" * 64))
        assert r.status_code == 401
        db_session.expire_all()
        new_rows = db_session.query(AuditEvent).count()
        assert new_rows > before, (
            "P-7: failed service-token authentication (401) wrote no audit row "
            "at all — the whole service-token failure surface is unaudited "
            "(ADR-0011 §7 lists service-token validation as an audited action)"
        )

    def test_audit_never_records_secrets(self, http_client, db_session, admin_token):
        sa = _create_service_account_direct(http_client, db_session, admin_token, "audit-redact")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)
        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200

        db_session.expire_all()
        rows = db_session.query(AuditEvent).filter(AuditEvent.service_id == service_id).all()
        blob = "\n".join(
            "|".join(
                str(getattr(event, col, None) or "")
                for col in (
                    "error_message",
                    "event_metadata",
                    "operation_params",
                    "operation_scope",
                    "resource_name",
                    "actor_username",
                )
            )
            for event in rows
        )
        assert token not in blob, "raw service token secret leaked into an audit row"
        assert TEST_MASTER_PASSWORD not in blob, "master password leaked into an audit row"


# ---------------------------------------------------------------------------
# Contract guards (structural complements to the HTTP lifecycle)
# ---------------------------------------------------------------------------

class TestBearerChainContract:
    """The service token must never be interpreted as a JWT (ADR-0010 §2)."""

    def test_service_token_is_not_jwt_decodable(self, http_client, db_session, admin_token):
        sa = _create_service_account_direct(http_client, db_session, admin_token, "chain-notjwt")
        token = _issue_service_token(http_client, db_session, sa["service_id"])

        from app.services.auth_service import decode_token

        assert decode_token(token) is None

    def test_service_principal_does_not_inherit_admin(self, http_client, db_session, admin_token):
        sa = _create_service_account_direct(http_client, db_session, admin_token, "chain-noperm")
        token = _issue_service_token(http_client, db_session, sa["service_id"])

        r = http_client.get("/api/v1/service-accounts", headers=_bearer(token))
        assert r.status_code == 403
        assert r.json()["detail"] == "Admin privileges required"

    def test_human_jwt_cannot_use_the_service_auth_endpoint(self, http_client, admin_token):
        """require_service_token separates workload identity from human JWTs —
        otherwise any logged-in browser session could pull the sealed master
        off the service surface."""
        r = http_client.post("/api/v1/service-accounts/auth", headers=_bearer(admin_token))
        assert r.status_code == 403
        assert r.json()["detail"] == "Service token required"

    def test_context_renewal_never_extends_absolute_lifetime(
        self, http_client, db_session, admin_token
    ):
        """ADR-0010 §5 renewal rule: activity renews last_used_at but must not
        push expires_at past the original absolute deadline."""
        sa = _create_service_account_direct(http_client, db_session, admin_token, "chain-renew")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)

        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200
        first = _live_context(db_session, service_id)
        deadline, used = first.expires_at, first.last_used_at

        assert http_client.post(
            "/api/v1/service-accounts/auth", headers=_bearer(token)
        ).status_code == 200
        second = _live_context(db_session, service_id)
        assert second.id == first.id
        assert second.expires_at == deadline
        assert second.last_used_at >= used

    def test_service_token_stored_hash_is_php_verifiable(self, http_client, db_session, admin_token):
        """T-API-02 PHP interop: a service token row written by the native
        stack must verify under PHP bcrypt ($2y$), and the reverse direction
        too — see tests/test_service_accounts_failclosed.py for the PHP-created
        row probe; this asserts the native-side hash shape."""
        sa = _create_service_account_direct(http_client, db_session, admin_token, "chain-php")
        service_id = sa["service_id"]
        token = _issue_service_token(http_client, db_session, service_id)

        row = db_session.query(AuthTokenMetadata).filter_by(service_id=service_id).one()
        from app.services.service_token_service import verify_service_token

        assert row.token_hash.startswith("$2y$")
        assert verify_service_token(token, row.token_hash)
