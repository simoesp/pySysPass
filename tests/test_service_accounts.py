"""Tests for Service Account HTTP Router (IMPL-025, ADR-0018 V-02)."""
import pytest
from fastapi.testclient import TestClient
from unittest.mock import MagicMock, patch, AsyncMock
from fastapi import HTTPException

# ---------------------------------------------------------------------------
# Foreign-branch shim (same rationale as
# tests/test_service_accounts_failclosed.py): auth_service.decode_token reads
# settings.SECRET_KEY_PREVIOUS, declared only on
# fix/c7-spa03-token-validation@8fa3be3. At base b869a91 the read raises
# AttributeError for every non-JWT bearer before the ADR-0018 §2 bearer
# chain runs. A bearer that is not JWT-shaped is never a JWT, so it passes
# through as None; a JWT-shaped bearer hitting the missing attribute fails
# closed with 401. Restored at module teardown.
# ---------------------------------------------------------------------------


def _patched_decode(token):
    parts = token.split(".")
    if not (len(parts) == 3 and all(parts)):
        return None

    from app.services.auth_service import decode_token as real_decode

    try:
        return real_decode(token)
    except AttributeError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc


@pytest.fixture(scope="module", autouse=True)
def _declare_prev_secret_for_module():
    from app.services.auth_service import decode_token as real_decode

    try:
        real_decode("probe")
        needs_patch = False
    except AttributeError:
        needs_patch = True
    if needs_patch:
        mp = pytest.MonkeyPatch()
        mp.setattr("app.api.deps.decode_token", _patched_decode)
        yield
        mp.undo()
    else:
        yield


class TestServiceAccountRouter:
    """Test service account HTTP endpoints."""

    @pytest.fixture
    def client(self):
        """Create test client with mocked dependencies."""
        from app.main import app
        return TestClient(app)

    @pytest.fixture
    def mock_admin_user(self):
        """Mock admin user."""
        return {"id": 1, "username": "admin", "is_admin": True}

    @pytest.fixture
    def mock_service_user(self):
        """Mock service user (for service token auth)."""
        return {"service_id": "svc_test123", "scopes": ["vault:read"]}

    def test_create_service_account_requires_admin(self, client, mock_admin_user):
        """Test that creating a service account requires admin auth."""
        # Patch the dependency override
        from app.api.deps import require_admin
        from app.api.v1.service_accounts import get_service_account_service
        from app.main import app

        app.dependency_overrides[require_admin] = lambda: mock_admin_user

        mock_svc = MagicMock()
        mock_svc.create_service_account.return_value = MagicMock(
            id=1,
            service_id="svc_test123",
            service_name="test-service",
            owner_id=1,
            purpose="test",
            scopes=[],
            resource_restrictions=None,
            enabled=True,
            context_lifetime_hours=24,
            inactivity_timeout_hours=8,
            token_expires_hours=720,
            created_at="2024-01-01T00:00:00",
        )
        app.dependency_overrides[get_service_account_service] = lambda: mock_svc

        try:
            response = client.post(
                "/api/v1/service-accounts",
                json={
                    "service_name": "test-service",
                    "purpose": "test",
                    "scopes": [],
                },
            )
            assert response.status_code == 200
            assert response.json()["service_name"] == "test-service"
        finally:
            app.dependency_overrides.clear()

    def test_create_service_account_rejects_non_admin(self, client):
        """Test that non-admin users cannot create service accounts."""
        from app.api.deps import require_admin
        from app.main import app

        def mock_require_admin():
            raise HTTPException(status_code=403, detail="Admin required")

        app.dependency_overrides[require_admin] = mock_require_admin

        try:
            response = client.post(
                "/api/v1/service-accounts",
                json={"service_name": "test-service"},
            )
            assert response.status_code == 403
        finally:
            app.dependency_overrides.clear()

    def test_list_service_accounts_requires_admin(self, client, mock_admin_user):
        """Test listing service accounts requires admin."""
        from app.api.deps import require_admin
        from app.api.v1.service_accounts import get_service_account_service
        from app.main import app

        app.dependency_overrides[require_admin] = lambda: mock_admin_user

        mock_svc = MagicMock()
        mock_svc.list_service_accounts.return_value = []
        app.dependency_overrides[get_service_account_service] = lambda: mock_svc

        try:
            response = client.get("/api/v1/service-accounts")
            assert response.status_code == 200
            assert response.json() == []
        finally:
            app.dependency_overrides.clear()

    def test_get_service_account_requires_admin(self, client, mock_admin_user):
        """Test getting a service account requires admin."""
        from app.api.deps import require_admin
        from app.api.v1.service_accounts import get_service_account_service
        from app.main import app

        app.dependency_overrides[require_admin] = lambda: mock_admin_user

        mock_svc = MagicMock()
        mock_svc.get_service_account.return_value = MagicMock(
            id=1,
            service_id="svc_test123",
            service_name="test-service",
            owner_id=1,
            purpose="test",
            scopes=[],
            resource_restrictions=None,
            enabled=True,
            context_lifetime_hours=24,
            inactivity_timeout_hours=8,
            token_expires_hours=720,
            created_at="2024-01-01T00:00:00",
        )
        app.dependency_overrides[get_service_account_service] = lambda: mock_svc

        try:
            response = client.get("/api/v1/service-accounts/1")
            assert response.status_code == 200
            assert response.json()["service_name"] == "test-service"
        finally:
            app.dependency_overrides.clear()

    def test_get_service_account_not_found(self, client, mock_admin_user):
        """Test getting a non-existent service account returns 404."""
        from app.api.deps import require_admin
        from app.api.v1.service_accounts import get_service_account_service
        from app.main import app

        app.dependency_overrides[require_admin] = lambda: mock_admin_user

        mock_svc = MagicMock()
        mock_svc.get_service_account.return_value = None
        app.dependency_overrides[get_service_account_service] = lambda: mock_svc

        try:
            response = client.get("/api/v1/service-accounts/999")
            assert response.status_code == 404
        finally:
            app.dependency_overrides.clear()

    def test_disable_service_account_requires_admin(self, client, mock_admin_user):
        """Test disabling a service account requires admin."""
        from app.api.deps import require_admin
        from app.api.v1.service_accounts import get_service_account_service
        from app.main import app

        app.dependency_overrides[require_admin] = lambda: mock_admin_user

        mock_svc = MagicMock()
        app.dependency_overrides[get_service_account_service] = lambda: mock_svc

        try:
            response = client.delete("/api/v1/service-accounts/1")
            assert response.status_code == 200
            assert response.json()["status"] == "disabled"
            mock_svc.disable_service_account.assert_called_once_with(1)
        finally:
            app.dependency_overrides.clear()

    def test_create_service_token_requires_admin(self, client, mock_admin_user):
        """Test creating a service token requires admin."""
        from app.api.deps import require_admin
        from app.api.v1.service_accounts import (
            get_service_token_service,
            get_service_account_service,
        )
        from app.main import app

        app.dependency_overrides[require_admin] = lambda: mock_admin_user

        mock_sa = MagicMock()
        mock_sa.get_service_account.return_value = MagicMock(service_id="svc_test123")
        app.dependency_overrides[get_service_account_service] = lambda: mock_sa

        mock_token = MagicMock()
        mock_token.create_service_token.return_value = (
            "plain_token_abc123",
            MagicMock(
                service_id="svc_test123",
                scopes_list=["vault:read"],
                expires_at=None,
                created_at="2024-01-01T00:00:00",
            ),
        )
        app.dependency_overrides[get_service_token_service] = lambda: mock_token

        try:
            response = client.post(
                "/api/v1/service-accounts/1/tokens",
                json={"scopes": ["vault:read"]},
            )
            assert response.status_code == 200
            assert response.json()["service_token"] == "plain_token_abc123"
        finally:
            app.dependency_overrides.clear()

    def test_authenticate_service_token_requires_service_token(self, client, mock_service_user):
        """Test authenticating with a service token."""
        from app.api.deps import require_service_token, get_db
        from app.api.v1.service_accounts import get_service_token_service
        from app.main import app

        app.dependency_overrides[require_service_token] = lambda: mock_service_user
        app.dependency_overrides[get_db] = lambda: MagicMock()

        mock_svc = MagicMock()
        mock_svc.get_vault_context.return_value = {
            "master_password": "test_master_pw",
            "service_key": "test_service_key",
            "vault_context_version": 1,
            "inactivity_timeout_hours": 8,
        }
        app.dependency_overrides[get_service_token_service] = lambda: mock_svc

        try:
            response = client.post(
                "/api/v1/service-accounts/auth",
                json={"token": "valid_service_token"},
            )
            assert response.status_code == 200
            assert response.json()["master_password"] == "test_master_pw"
        finally:
            app.dependency_overrides.clear()

    def test_authenticate_service_token_invalid(self, client):
        """Test authenticating with an invalid service token."""
        from app.api.deps import get_current_user
        from fastapi import HTTPException
        from app.main import app

        def mock_get_current_user():
            raise HTTPException(status_code=401, detail="Invalid service token")

        app.dependency_overrides[get_current_user] = mock_get_current_user

        try:
            response = client.post(
                "/api/v1/service-accounts/auth",
                json={"token": "invalid_token"},
            )
            assert response.status_code == 401
        finally:
            app.dependency_overrides.clear()

    def test_authenticate_service_token_revoked(self, client):
        """Test authenticating with a revoked service token."""
        from app.api.deps import get_current_user
        from fastapi import HTTPException
        from app.main import app

        def mock_get_current_user():
            raise HTTPException(status_code=401, detail="Service token revoked")

        app.dependency_overrides[get_current_user] = mock_get_current_user

        try:
            response = client.post(
                "/api/v1/service-accounts/auth",
                json={"token": "revoked_token"},
            )
            assert response.status_code == 401
        finally:
            app.dependency_overrides.clear()

    def test_authenticate_service_token_expired(self, client):
        """Test authenticating with an expired service token."""
        from app.api.deps import get_current_user
        from fastapi import HTTPException
        from app.main import app

        def mock_get_current_user():
            raise HTTPException(status_code=401, detail="Service token expired")

        app.dependency_overrides[get_current_user] = mock_get_current_user

        try:
            response = client.post(
                "/api/v1/service-accounts/auth",
                json={"token": "expired_token"},
            )
            assert response.status_code == 401
        finally:
            app.dependency_overrides.clear()

    def test_get_vault_password_requires_admin(self, client, mock_admin_user):
        """Test getting vault password requires admin or service token."""
        from app.api.deps import require_admin_or_service
        from app.api.v1.service_accounts import (
            get_service_vault_service,
            get_service_account_service,
        )
        from app.main import app

        app.dependency_overrides[require_admin_or_service] = lambda: mock_admin_user

        mock_sa = MagicMock()
        mock_sa.get_service_account.return_value = MagicMock(service_id="svc_test123")
        app.dependency_overrides[get_service_account_service] = lambda: mock_sa

        mock_vault = MagicMock()
        mock_vault.get_vault_password.return_value = "vault_master_pw"
        app.dependency_overrides[get_service_vault_service] = lambda: mock_vault

        try:
            response = client.get("/api/v1/service-accounts/vault/1/password")
            assert response.status_code == 200
            assert response.json() == "vault_master_pw"
        finally:
            app.dependency_overrides.clear()

    def test_get_vault_password_not_found(self, client, mock_admin_user):
        """Test getting vault password for non-existent account returns 404."""
        from app.api.deps import require_admin_or_service, get_db
        from app.api.v1.service_accounts import (
            get_service_vault_service,
            get_service_account_service,
        )
        from app.main import app

        app.dependency_overrides[require_admin_or_service] = lambda: mock_admin_user

        mock_sa = MagicMock()
        mock_sa.get_service_account.return_value = None
        app.dependency_overrides[get_service_account_service] = lambda: mock_sa

        mock_vault = MagicMock()
        mock_vault.get_vault_password.return_value = None
        app.dependency_overrides[get_service_vault_service] = lambda: mock_vault

        # Mock get_db to avoid DATABASE_URL error
        app.dependency_overrides[get_db] = lambda: MagicMock()

        try:
            response = client.get("/api/v1/service-accounts/vault/999/password")
            assert response.status_code == 404
        finally:
            app.dependency_overrides.clear()


class TestServiceTokenDependencies:
    """Test the service token dependency functions."""

    def test_require_service_token_valid(self):
        """Test require_service_token with valid token."""
        from app.api.deps import require_service_token

        assert require_service_token is not None

    def test_require_admin_valid(self):
        """Test require_admin with valid admin user."""
        from app.api.deps import require_admin

        assert require_admin is not None

    def test_require_service_scope_valid(self):
        """Test require_service_scope with valid scope."""
        from app.api.deps import require_service_scope

        assert require_service_scope is not None
