"""Admins may manage service accounts; service tokens themselves may not (ADR-0005/0007/0010)."""
import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.main import app
from app.models.service_account import AuthTokenMetadata, ServiceAccount
from app.services.service_token_service import hash_service_token

# The module-scoped autouse fixture in that module patches decode_token with a
# 500-safe copy for the whole session. That was necessary at 59c5a10 (importing
# app.services.auth_service raised AttributeError: SECRET_KEY_PREVIOUS), but
# auth_service is fixed at this base and no longer references the missing
# setting -- see _auth_service_import_is_clean. The patch must therefore stay
# module-local: applied globally it hides real JWT decode failures from every
# other bearer test in the session.
from tests.test_service_accounts_failclosed import _auth_service_import_is_clean  # noqa: F401,E402


@pytest.fixture()
def http_client(db_session):
    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app, raise_server_exceptions=False)
    finally:
        app.dependency_overrides.clear()


@pytest.fixture()
def seeded_service(db_session):
    from app.models.account import User
    from app.services.auth_service import get_password_hash

    # owner_id is a FK to User.id; create the owner row first so MySQL's
    # FK constraint (1452) does not reject the insert.
    owner = User(
        id=1,
        name="Seed Owner",
        username="seed-owner",
        email="seed@example.com",
        password=get_password_hash("testpassword").encode("utf-8"),
        isUserAdmin=False,
        userGroupId=1,
        userProfileId=1,
        hashSalt=b"test-salt",
        loginCount=0,
        lastUpdateMPass=0,
    )
    db_session.add(owner)
    db_session.flush()

    db_session.add_all(
        [
            ServiceAccount(
                service_id="svc-authz",
                service_name="authz-service",
                owner_id=1,
                purpose="authorization probe",
                scopes='["read", "vault:read"]',
                enabled=True,
            ),
            AuthTokenMetadata(
                service_id="svc-authz",
                token_hash=hash_service_token("e" * 64),
                owner_id=1,
                scopes='["read", "vault:read"]',
                revoked=False,
            ),
        ]
    )
    db_session.commit()


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


class TestServicePrincipalCannotManageServiceAccounts:
    """Criterion 5: service tokens reach the workload path only, never the admin surface."""

    @pytest.mark.parametrize(
        "method,path",
        [
            ("GET", "/api/v1/service-accounts"),
            ("GET", "/api/v1/service-accounts/1"),
            ("DELETE", "/api/v1/service-accounts/1"),
            ("POST", "/api/v1/service-accounts"),
            ("POST", "/api/v1/service-accounts/1/tokens"),
            ("GET", "/api/v1/service-accounts/vault/1/password"),
        ],
    )
    def test_admin_endpoints_denied_to_service_token(self, http_client, seeded_service, method, path):
        response = http_client.request(method, path, headers=_bearer("e" * 64), json={})
        assert response.status_code == 403, (method, path, response.text)
        assert response.json()["detail"] == "Admin privileges required"

    def test_workload_auth_endpoint_allowed_for_service_token(self, http_client, seeded_service, monkeypatch):
        """The same token that is denied admin surfaces may still fetch its vault context."""
        import app.services.service_token_service as sts

        monkeypatch.setattr(
            sts.ServiceTokenService,
            "get_vault_context",
            lambda self, service_id: {
                "service_id": service_id,
                "master_password": "sealed",
                "service_key": "key",
                "vault_context_version": 1,
                "inactivity_timeout_hours": 4.0,
            },
        )
        response = http_client.post("/api/v1/service-accounts/auth", headers=_bearer("e" * 64))
        assert response.status_code == 200, response.text
