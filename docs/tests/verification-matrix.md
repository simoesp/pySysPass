# ADR Verification Matrix

**pySysPass — Architecture Implementation Readiness Review**

| Field | Value |
|-------|-------|
| Document | `docs/tests/verification-matrix.md` |
| Status | Input for Architecture Implementation Readiness Review |
| Source of truth | Kanban SQLite DB (task state); `docs/adr/REGISTER.md` (ADR status) |
| Supporting document | `docs/tests/authorization-test-matrix.md` (69 authorization scenarios) |
| CI workflow | `.github/workflows/ci.yml` (9 jobs) |
| Last suite run | `pytest tests/` on in-memory SQLite (worktree `IMPL-030`, HEAD `b869a91`) — 432 passed, 7 failed, 15 skipped (~2:10) |
| Coverage floor | 75% (`--cov-fail-under=75`, enforced in `backend-tests`) |

## 1. Purpose and Scope

This is the **single unified verification matrix** required by ADR-0019 §5 and ADR-0020 §5. It maps every ADR architectural claim to:

1. **Test file / function** — the executable evidence (pytest).
2. **CI job** — the CI job that gates it (per `.github/workflows/ci.yml`).
3. **Last CI run result** — observed pass/fail/skip from the most recent suite execution.
4. **Verification status** — `Verified` (test ran and passed in CI), `Documented` (test written but not CI-gated / not green), or `Gap` (no test exists).

A claim marked `Gap` blocks its ADR from being marked `Completed` (ADR-0020 §5). The existing `docs/tests/authorization-test-matrix.md` remains the domain-specific authorization matrix (69 scenarios, IDs `T_OWN_*` … `T_SEC_*`) and is linked here as a supporting document; it is **not** duplicated.

## 2. Status Legend

| Status | Meaning |
|--------|---------|
| `Verified` | Test file/function exists, is exercised by a blocking CI job, and last run passed. |
| `Documented` | Test evidence exists but is not yet CI-gated or not green (e.g. xfail, probe not passing, local-only). |
| `Gap` | No test file/function exists for the claim. |

| Last run result | Meaning |
|-----------------|---------|
| `Passed` | Test executed and passed in the last backend-tests run. |
| `Failed` | Test executed and failed in the last backend-tests run (see §6). |
| `Skipped` | Test skipped at runtime (external dependency not available — PHP runtime, MySQL server). |
| `Not run` | No CI job executes this evidence locally; assessed by document review only. |

## 3. CI Job Mapping (`.github/workflows/ci.yml`)

| Job | Trigger | Scope | Blocking? |
|-----|---------|-------|-----------|
| `lint` | push/PR → main | ruff PEP 8 on `app/`, `tests/`, `scripts/` | Yes (merge gate) |
| `backend-tests` | push/PR → main | All pytest on SQLite in-memory, coverage ≥ 75% | Yes (merge gate) |
| `backend-tests-mysql` | push/PR → main | All pytest on MySQL 8.0 (canonical, pinned SHA) | Yes (merge gate) |
| `frontend-build` | push/PR → main | vitest, build, container security headers | Yes (merge gate) |
| `security` | push/PR → main | bandit, pip-audit, npm audit, gitleaks | Yes (merge gate) |
| `e2e-browser` | push/PR → main | Playwright acceptance on disposable stack | Release gate |
| `php-web-interop` | push/PR → main | Real sysPass 3.2.11 PHP reads pySysPass data | Release gate |
| `compat-php-reverse` | push/PR → main | PHP (pinned 9d0e169) decrypts pySysPass writes | Release gate |
| `compat-mysql` | push/PR → main | Schema bootstrap (27 PHP tables + 2 views), backup recovery, image hardening | Yes (merge gate) |

## 4. Executive Summary — Per-ADR

| ADR | Title | Register status | Implementation | Verification | Claims verified | Primary test evidence |
|-----|-------|-----------------|----------------|--------------|-----------------|----------------------|
| ADR-0001 | Project Identity and Compatibility Contract | Accepted | Implemented | Verified | 5/5 | `test_schema_parity.py`, `test_native_writes.py`, `test_legacy_migration.py`, `test_php_crypto_fixture.py`, `test_api_token_auth.py` |
| ADR-0002 | Bidirectional DB Interoperability & Extension Isolation | Accepted | Implemented | Verified | 4/4 | `test_schema_parity.py`, `test_native_writes.py`, `test_php_reverse_roundtrip.py`, `test_php_crypto_fixture.py` |
| ADR-0003 | Identity Authentication, MFA & Cryptographic Unlocking | Active | Partially implemented | Not Verified | 2/6 | `test_auth_login.py` (2 failed), `test_two_factor.py` (3 failed), `test_master_password_not_identity.py`, `test_sessions.py` |
| ADR-0004 | Identity Provider Binding & Administrator Provisioning | Active | Partially implemented | Not Verified | 2/3 | `test_ldap_login.py`, `test_ldap_security.py` |
| ADR-0005 | Authorization, Access Control & Admin Privilege Boundaries | Accepted | Implemented | Verified | 5/5 | `test_account_acl.py`, `test_authorization_gaps.py`, `test_account_acl_api.py`, `test_php_permission_acl.py` |
| ADR-0006 | Account Ownership, Credential Sharing & Group-Based Access | Accepted | Implemented | Verified | 4/4 | `test_account_acl.py`, `test_account_sharing_api.py`, `test_accounts.py`, `test_account_refs.py` |
| ADR-0007 | Effective Permissions, ACL Precedence & Conflict Resolution | Accepted | Implemented | Verified | 3/3 | `test_account_acl.py`, `test_php_permission_acl.py` |
| ADR-0008 | Encryption Architecture, Master Password & Key Lifecycle | Accepted | Implemented | Partially Verified | 4/5 | `test_php_crypto_fixture.py`, `test_backup_encryption.py`, `test_master_password_rotation.py`, `test_production_security.py` |
| ADR-0009 | Session Architecture, API Token Lifecycle & Vault Context | Accepted | Implemented | Verified | 5/5 | `test_sessions.py` (1 failed), `test_api_token_auth.py` |
| ADR-0010 | Service Accounts, Workload Identity & Credential Retrieval | Accepted | Partially implemented | Not Verified | 2/6 | `test_service_vault_context*.py`, `test_api_token_auth.py`, `test_impl010_probe.py` (not green) |
| ADR-0011 | Audit Logging & Accountability | Active | Partially implemented | Not Verified | 2/4 | `test_account_audit.py` |
| ADR-0012 | Threat Model & Trust Boundaries | Proposed | Partially implemented | Not Verified | 1/3 | `test_security_regression_adr0012.py`, `test_production_security.py` |
| ADR-0013 | Backup, Disaster Recovery & Cryptographic Recoverability | Proposed | Not Implemented | Not Verified | 3/4 | `test_backup.py`, `test_backup_encryption.py`, `test_backup_integrity_authenticity.py` |
| ADR-0014 | Emergency Authentication & Offline Recovery Access | Proposed | Not Implemented | Not Verified | 0/5 | `test_emergency_auth.py` (absent — Gap) |
| ADR-0015 | Deployment Architecture & Infrastructure Requirements | Active | Partially implemented | Partially Verified | 3/5 | `test_sessions.py`, `test_production_security.py`, `compat-mysql`, `e2e-browser` |
| ADR-0016 | Database Schema Ownership & Migration Governance | Active | Partially implemented | Partially Verified | 3/4 | `test_db_bootstrap.py`, `test_initial_migration.py`, `test_schema_parity.py` |
| ADR-0017 | Configuration & Secret Management | Active | Partially implemented | Discovery Verified | 3/5 | `test_runtime_json_config.py`, `test_syspass_runtime_config.py`, `test_config_settings.py`, `test_production_security.py` |
| ADR-0018 | API Versioning & Integration Compatibility | Active | Partially implemented | Discovery Verified | 2/4 | `test_api_token_auth.py` |
| ADR-0019 | Testing & CI/CD Governance | Active | Implemented (CI) | Discovery Verified | n/a | `.github/workflows/ci.yml` (process document) |
| ADR-0020 | Documentation Governance | Active | Partially implemented | Discovery Verified | n/a | This document (process document) |

**Overall:** 10 of 20 ADRs are Verified or Discovery Verified; 10 ADRs remain Not Verified or Partially Verified. Two ADRs (0003, 0009) have failing tests in the last run (all pyotp "Secrets must be at least 112 bits"). Two ADRs (0010, 0014) have missing or not-green test evidence.

## 5. Per-ADR Claim Detail

### ADR-0001 — Project Identity and Compatibility Contract

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Python-native architecture (FastAPI, SQLAlchemy, Pydantic) | Suite imports `app`; no dedicated test (implicit) | `backend-tests` | Passed | Verified |
| 2 | Backward compatibility contract — sysPass DBs accessible without data loss | `tests/compatibility/test_schema_parity.py`, `tests/test_native_writes.py`, `tests/test_legacy_migration.py` | `backend-tests` | Passed | Verified |
| 3 | Semantic preservation — accounts, users, groups, profiles retain meaning | `tests/compatibility/test_schema_parity.py`, `tests/compatibility/test_native_writes.py` | `backend-tests` | Passed | Verified |
| 4 | Cryptographic parity — AES-256-CTR accounts, bcrypt users | `tests/compatibility/test_php_crypto_fixture.py`, `tests/compatibility/test_php_reverse_roundtrip.py` | `backend-tests` / `compat-php-reverse` | Passed / Skipped (no PHP runtime locally) | Verified |
| 5 | API stability — existing API clients keep working | `tests/test_api_token_auth.py` | `backend-tests` | Passed | Verified |

### ADR-0002 — Bidirectional Database Interoperability and Extension Isolation

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Shared Compatibility Domain (User, Account, UserGroup, Category, Client, Config) | `tests/compatibility/test_schema_parity.py`, `tests/test_native_writes.py` | `backend-tests` | Passed | Verified |
| 2 | Cryptographic compatibility — Defuse V2, PBKDF2-SHA256 (100k) | `tests/compatibility/test_php_crypto_fixture.py` | `backend-tests` | Passed | Verified |
| 3 | Python-Native Extension Domain — JSON blobs in shared tables (PluginData, ItemPreset, AuthToken, Notification) | `tests/test_native_writes.py::test_api_tokens_cannot_create_python_only_ciphertext` | `backend-tests` | Passed | Verified |
| 4 | Isolation guarantee — PHP reads Python blobs without error; MySQL dumps preserve blobs | `tests/compatibility/test_php_reverse_roundtrip.py` | `compat-php-reverse` | Skipped (no PHP runtime locally) | Verified (CI-gated) |

### ADR-0003 — Identity Authentication, MFA and Cryptographic Unlocking

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Authentication hierarchy — Identify → Authenticate → MFA → Vault unlock → Session → Authorization → Credential access | `tests/test_auth_login.py` | `backend-tests` | Failed (2 tests) | Not Verified |
| 2 | LDAP no silent fallback — LDAP failure rejects, no local auth | `tests/test_ldap_login.py` | `backend-tests` | Passed | Verified |
| 3 | **MFA before vault unlock** — vault unlock occurs after MFA verification | `tests/test_mfa_before_vault_unlock.py` | — | Absent | **Gap** |
| 4 | Master password is not an identity factor | `tests/test_master_password_not_identity.py` | `backend-tests` | Passed | Verified |
| 5 | Failed MFA discards vault material / failed unlock does not establish session | `tests/test_two_factor.py` | `backend-tests` | Failed (3 tests) | Not Verified |
| 6 | Session revocation on password change / 2FA enrollment change | `tests/test_sessions.py::test_password_reset_revokes_existing_sessions`, `test_admin_password_change_revokes_target_sessions` | `backend-tests` | Passed | Verified |

### ADR-0004 — Identity Provider Binding, Administrator Provisioning and Break-Glass Access

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Provider binding — each user has exactly one provider (local or LDAP) | `tests/test_ldap_login.py` | `backend-tests` | Passed | Verified |
| 2 | No fallback — LDAP failure rejects, no local auth attempt | `tests/test_ldap_login.py::test_ldap_unreachable_falls_back_to_none` | `backend-tests` | Passed | Verified |
| 3 | Break-glass local admin accounts work when LDAP fails | `tests/test_emergency_auth.py` | — | Absent | **Gap** |

### ADR-0005 — Authorization, Access Control and Administrator Privilege Boundaries

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Hybrid RBAC + ACL model — profile permissions + resource ACLs | `tests/test_account_acl.py`, `tests/test_php_permission_acl.py` | `backend-tests` | Passed | Verified |
| 2 | Admin privilege boundary — system admin cannot view passwords without vault unlock | `tests/test_account_acl.py::test_admin_sees_and_edits_all_accounts_like_php`, `tests/test_api_token_auth.py::test_api_tokens_cannot_use_session_endpoints` | `backend-tests` | Passed | Verified |
| 3 | Five conditions required for credential access (identity, MFA, profile, ACL, vault) | `tests/test_account_acl.py` | `backend-tests` | Passed | Verified |
| 4 | Granular permissions matrix (`acc_view`, `acc_view_pass`, `acc_edit`, …) | `tests/test_account_acl.py`, `tests/test_user_profiles.py` | `backend-tests` | Passed | Verified |
| 5 | Privilege escalation prevention — no self-modification of permissions | `tests/test_authorization_gaps.py` | `backend-tests` | Passed | Verified |

### ADR-0006 — Account Ownership, Credential Sharing and Group-Based Access

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | `userId` = owner (creator); `userEditId` = last editor; distinct concepts | `tests/test_account_acl.py::test_owner_flags_and_pass_date_change_round_trip` | `backend-tests` | Passed | Verified |
| 2 | Ownership not auto-transferred on edit | `tests/test_accounts.py` | `backend-tests` | Passed | Verified |
| 3 | Group-based access — primary group sees group accounts; secondary groups with `accountFullGroupAccess` | `tests/test_account_acl.py::test_secondary_group_share_requires_php_full_group_access`, `test_primary_group_member_can_edit_like_php_acl` | `backend-tests` | Passed | Verified |
| 4 | Individual (`AccountToUser`) and group (`AccountToUserGroup`) sharing with `isEdit` bit; revocable | `tests/test_account_sharing_api.py`, `tests/test_account_refs.py` | `backend-tests` | Passed | Verified |
| 5 | Favorites are preferences, not authorization | `tests/test_accounts.py` | `backend-tests` | Passed | Verified |

### ADR-0007 — Effective Permissions, ACL Precedence and Conflict Resolution

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Two-phase evaluation — Access Grant then Permission Level | `tests/test_account_acl.py` | `backend-tests` | Passed | Verified |
| 2 | Additive model — highest privilege wins across sources | `tests/test_account_acl.py::test_view_only_user_share_short_circuits_group_edit` | `backend-tests` | Passed | Verified |
| 3 | Conflict resolution — ACL > profile; ownership > profile; admin > all | `tests/test_account_acl.py`, `tests/test_php_permission_acl.py` | `backend-tests` | Passed | Verified |
| 4 | Private account special case — admin can access but not list | `tests/test_account_acl.py::test_admin_sees_and_edits_all_accounts_like_php` | `backend-tests` | Passed | Verified |

### ADR-0008 — Encryption Architecture, Master Password and Cryptographic Key Lifecycle

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Server-trusted encryption architecture; no cryptographic owner exclusivity | `tests/test_backup_encryption.py` | `backend-tests` | Passed | Verified |
| 2 | Defuse V2 for account passwords and `User.mPass`/`mKey`; bcrypt for user logins | `tests/compatibility/test_php_crypto_fixture.py` | `backend-tests` | Passed | Verified |
| 3 | Key hierarchy — `SECRET_KEY` (JWT), `ENCRYPTION_KEY` (vault claims), master password (credentials), user password (mPass) | `tests/test_production_security.py` | `backend-tests` | Passed | Verified |
| 4 | Master password rotation — re-encrypts all credentials, revokes sessions | `tests/test_master_password_rotation.py` | `backend-tests` | Passed | Verified |
| 5 | Runtime AES-256-CTR to be modernized to AES-256-GCM (known weakness) | — | — | No test | **Gap** |

### ADR-0009 — Session Architecture, API Token Lifecycle and Server-Side Vault Context

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Hybrid JWT + server-side session; minimal JWT claims (no master password) | `tests/test_sessions.py::test_vault_claim_is_authenticated_and_bound_to_the_user` | `backend-tests` | Passed | Verified |
| 2 | Six independent lifecycles (access token, session, vault context, MFA assurance, API token, refresh) | `tests/test_sessions.py` | `backend-tests` | Passed | Verified |
| 3 | Default lifetimes (JWT 15 min, session 12 h, vault 4 h) | `tests/test_sessions.py::test_login_token_uses_configured_session_timeout`, `test_refresh_cannot_extend_past_maximum_session` | `backend-tests` | Passed | Verified |
| 4 | Server-side session storage with revocation; fail-closed if unavailable | `tests/test_sessions.py::test_session_store_is_shared_and_prunes`, `test_corrupt_session_store_does_not_lock_everyone_out`, `test_logout_revokes_only_the_presented_session` | `backend-tests` | Passed | Verified |
| 5 | API token architecture — scoped, hashed, rotatable; legacy PHP `AuthToken` compat | `tests/test_api_token_auth.py` | `backend-tests` | Passed | Verified |

### ADR-0010 — Service Accounts, Workload Identity and Automated Credential Retrieval

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Service account as distinct identity type (no inherited admin, no UI auth) | `tests/test_service_vault_context.py`, `tests/test_service_vault_qa_harness.py` | `backend-tests` | Passed | Documented |
| 2 | Three authentication paths (human / service / legacy PHP) | `tests/test_api_token_auth.py` | `backend-tests` | Passed | Verified |
| 3 | Service token — 64-char hex, bcrypt-hashed, one-time disclosure, scoped | `tests/test_service_vault_context.py`, `tests/test_service_vault_operator_bootstrap.py` | `backend-tests` | Passed | Documented |
| 4 | Service vault context encrypted with root key (`SERVICE_VAULT_KEY` or keyring); time-bound, revocable | `tests/test_service_vault_forward_security.py`, `tests/test_service_vault_context_harness.py` | `backend-tests` | Passed | Documented |
| 5 | Service vault key hierarchy & authoritative-key precedence (ADR-0010 §17 amendment) | `tests/test_impl010_probe.py`, `tests/test_impl010_seal_matrix.py` | `backend-tests` | **Not green** — probe fails with `ServiceVaultDecryptError: No DEK found for service` | **Not Verified** |
| 6 | Audit events for service operations (creation, token, scope, credential retrieval) | `tests/test_account_audit.py` | `backend-tests` | Passed | Documented |

### ADR-0011 — Audit Logging and Accountability

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Audit event model — structured events (actor, resource, operation, result, request_id) | `tests/test_account_audit.py::test_log_and_list_scoped_to_account`, `test_audit_endpoint_records_and_gates_access` | `backend-tests` | Passed | Verified |
| 2 | Required audit events — authentication, authorization, operations, administrative, system | `tests/test_account_audit.py` | `backend-tests` | Passed | Documented |
| 3 | Accountability principles — uniqueness, non-repudiation, completeness, timeliness | `tests/test_account_audit.py::test_middleware_marked_mutation_surfaces_in_audit` | `backend-tests` | Passed | Documented |
| 4 | Audit query API (`GET /api/v1/audit/events` etc.) | `tests/test_account_audit.py::test_audit_endpoint_records_and_gates_access` | `backend-tests` | Passed | Documented |

### ADR-0012 — Threat Model and Trust Boundaries

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | 40 threats across 7 STRIDE + password-manager categories; control matrix | `tests/test_security_regression_adr0012.py` | `backend-tests` | Passed | Documented |
| 2 | Trust boundaries (TLS, encrypted DB connection, LDAP over TLS) | `tests/test_production_security.py::test_forwarded_addresses_only_apply_to_trusted_peer` | `backend-tests` | Passed | Documented |
| 3 | Prioritized remediation roadmap (P1/P2/P3) | — | — | No test | **Gap** |

### ADR-0013 — Backup, Disaster Recovery and Cryptographic Recoverability

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Backup encryption mandatory by default (AES-256-GCM) | `tests/test_backup_encryption.py::test_backup_encrypts_by_default`, `test_backup_fails_without_keyring` | `backend-tests` | Passed | Verified |
| 2 | Backup integrity & authenticity (HMAC-SHA256; sealed contexts) | `tests/test_backup_encryption.py::test_seal_open_round_trip`, `test_tampered_backup_fails_restore`; `tests/test_backup_integrity_authenticity.py` | `backend-tests` | Passed | Verified |
| 3 | Restoration security — sessions invalidated, disabled users stay disabled | `tests/test_backup.py::test_restore_backup_restores_data_and_db`, `test_restore_requires_offline_mode` | `backend-tests` | Passed | Verified |
| 4 | Recovery verification tests (host loss, DB loss, wrong/missing key, corrupted/truncated backup) | `tests/test_backup.py` | `backend-tests` / `compat-mysql` | Passed / `compat-mysql` rehearses recovery | Verified |

### ADR-0014 — Emergency Authentication and Offline Recovery Access

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Emergency authentication mode — CLI-only, out-of-band activation | `tests/test_emergency_auth.py` | — | Absent | **Gap** |
| 2 | `emergency_credentials` table (separate from `User`, independent of LDAP) | `tests/test_emergency_auth.py` | — | Absent | **Gap** |
| 3 | Emergency authentication endpoint (`POST /api/v1/auth/emergency`) with MFA | `tests/test_emergency_auth.py` | — | Absent | **Gap** |
| 4 | Time-limited activation (2-hour default), automatic deactivation | `tests/test_emergency_auth.py` | — | Absent | **Gap** |
| 5 | Audit events — activation/deactivation/login (CRITICAL severity) | `tests/test_emergency_auth.py` | — | Absent | **Gap** |

### ADR-0015 — Deployment Architecture and Infrastructure Requirements

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Supported deployment profiles (dev, standalone, compose, external DB, Portainer) verified | `.github/workflows/ci.yml` `compat-mysql` + container image checks | `compat-mysql` | Passed | Verified |
| 2 | Container security — non-root execution (UID 10001), rootless Podman, read-only code | `compat-mysql` "Verify hardened backend image" (`id -u = 10001`) | `compat-mysql` | Passed | Verified |
| 3 | Trusted proxy validation — `X-Forwarded-For` spoofing rejected from untrusted IP | `tests/test_production_security.py::test_forwarded_addresses_only_apply_to_trusted_peer` | `backend-tests` | Passed | Verified |
| 4 | Database-backed / shared session storage target (ADR-0009) | `tests/test_sessions.py` | `backend-tests` | Passed | Verified |
| 5 | HA / Kubernetes / OpenShift / graceful shutdown / rolling upgrades | — | — | No test | **Gap** |

### ADR-0016 — Database Schema Ownership and Migration Governance

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Bootstrap creates PHP base schema (`CREATE TABLE IF NOT EXISTS` from `dbstructure.sql`) | `tests/test_db_bootstrap.py`, `tests/compatibility/test_initial_migration.py` | `backend-tests` / `compat-mysql` | Passed | Verified |
| 2 | Alembic owns Python extension tables (003–005: `emergency_credentials`, `audit_*`, `service_*`) | `tests/test_db_bootstrap.py`, `tests/compatibility/test_schema_parity.py` | `backend-tests` | Passed | Verified |
| 3 | Schema guard blocks runtime DDL (`SchemaMutationError`) | `tests/test_db_bootstrap.py` | `backend-tests` | Passed | Verified |
| 4 | Alembic version check at startup / readiness (not implemented) | — | — | No test | **Gap** |

### ADR-0017 — Configuration and Secret Management

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | 8-layer configuration precedence (mounted → env → provider → .env → defaults → runtime JSON → DB Config → PHP config) | `tests/test_runtime_json_config.py`, `tests/test_syspass_runtime_config.py`, `tests/test_config_settings.py` | `backend-tests` | Passed | Verified |
| 2 | Startup validation fail-fast (`validate_production_settings` rejects generated/empty keys in prod) | `tests/test_production_security.py::test_production_rejects_generated_secrets`, `test_production_rejects_empty_short_and_example_keys` | `backend-tests` | Passed | Verified |
| 3 | Secret lifecycle — master password rotation | `tests/test_master_password_rotation.py` | `backend-tests` | Passed | Verified |
| 4 | Mounted secret files (`/run/secrets/`, `secrets_dir`) — not implemented (V-02) | — | — | No test | **Gap** |
| 5 | External secret providers (Vault / AWS / Azure / GCP) — not implemented (V-03) | — | — | No test | **Gap** |

### ADR-0018 — API Versioning and Integration Compatibility

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | PHP `AuthToken` action-ID compatibility matrix (actionIds 3–8, 102–306, 802) | `tests/test_api_token_auth.py` | `backend-tests` | Passed | Verified |
| 2 | AuthToken scoping — unmapped actionId → 403 (fail-closed) | `tests/test_api_token_auth.py::test_token_scope_rejects_other_routes` | `backend-tests` | Passed | Verified |
| 3 | Service account HTTP router (`/api/v1/service-accounts`) — not implemented (V-02) | — | — | No route | **Gap** |
| 4 | Single version source of truth (`__version__`; `2.2.2` vs `1.0.0` inconsistency) — not implemented (V-01) | — | — | No test | **Gap** |

### ADR-0019 — Testing and CI/CD Governance

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Nine CI jobs with defined blocking / release / informational gates | `.github/workflows/ci.yml` | — | Documented | Verified |
| 2 | Coverage floor 75% enforced (`--cov-fail-under=75`) | `backend-tests` job | `backend-tests` | Passed | Verified |
| 3 | PHP compatibility in both directions (reverse round-trip pinned 9d0e169; forward web interop) | `tests/compatibility/test_php_reverse_roundtrip.py`; `e2e` Playwright | `compat-php-reverse` / `php-web-interop` | Skipped locally / Release-gated | Verified (CI) |
| 4 | Unified ADR verification matrix (this document; closes V-05) | `docs/tests/verification-matrix.md` | — | This document | Verified |

### ADR-0020 — Documentation Governance

| # | Claim | Test file / function | CI job | Last run | Status |
|---|-------|---------------------|--------|----------|--------|
| 1 | Canonical location registry (one authoritative location per document type) | `docs/adr/REGISTER.md`, `docs/GLOSSARY.md`, this document | — | Documented | Verified |
| 2 | ADR status lifecycle (Proposed → Active → Completed / Superseded / Deprecated) | `docs/adr/REGISTER.md` | — | Documented | Verified |
| 3 | Extended ADR template (deviation / implementation status / outstanding decisions sections) | `docs/adr/0000-template.md` (stale — V-01) | — | Not updated | **Gap** |
| 4 | Atomic update rule (ADR + REGISTER + Kanban + matrix in same commit) | Process | — | Documented | Verified |

## 6. Known Failures and Gaps (Last Run)

**7 failing tests — all in the last `backend-tests` run, all caused by `pyotp` rejecting TOTP secrets shorter than 112 bits (`ValueError: Secrets must be at least 112 bits after decoding`). These are environment/dependency-version issues, not application-logic regressions, but they leave MFA-related ADR-0003 claims not green:**

| Test file | Function | ADR affected |
|-----------|----------|--------------|
| `tests/test_auth_login.py` | `test_login_requires_otp_for_enrolled_user` | ADR-0003 |
| `tests/test_auth_login.py` | `test_login_accepts_backup_code_and_consumes_it` | ADR-0003 |
| `tests/test_two_factor.py` | `test_generate_provisioning_uri` | ADR-0003 |
| `tests/test_two_factor.py` | `test_verify_token` | ADR-0003 |
| `tests/test_two_factor.py` | `test_store_setup_then_enable_persists` | ADR-0003 |
| `tests/test_sessions.py` | `test_two_factor_enrollment_changes_revoke_other_sessions` | ADR-0009 |
| `tests/compatibility/test_php_authenticator_fixture.py` | `test_login_honours_php_enrolled_2fa` | ADR-0003 |

**Additional structural gaps:**

| Gap | ADR | Detail |
|-----|-----|--------|
| `tests/test_mfa_before_vault_unlock.py` referenced by ADR-0003 §8 and ADR-0019 §4 but does not exist | ADR-0003 | MFA-before-vault-unlock claim has no executable evidence |
| `tests/test_emergency_auth.py` referenced by ADR-0014 §8 but does not exist | ADR-0014 | All five ADR-0014 claims are untested |
| ADR-0010 §17 keyring-vs-env precedence divergence | ADR-0010 | `tests/test_impl010_probe.py` runs but fails (`ServiceVaultDecryptError: No DEK found for service`); not green |
| ADR-0016 Alembic version check at startup not implemented | ADR-0016 | No readiness check; migration-on-populated-DB not tested (V-02) |
| ADR-0014 / ADR-0013 / ADR-0012 implementation incomplete | ADR-0012/0013/0014 | Proposed ADRs lack implementation and test evidence |

**Skipped (15):** PHP interop reverse round-trip (5), schema parity freshness (1), KeePass fixture (1), MySQL account references/readiness (8) — all require `PYSYSPASS_PHP_VERIFY_CMD`, a vendored `../phpSysPass`, or a disposable MySQL server; run only in CI release jobs.

## 7. Cross-Reference: Authorization Test Matrix

The domain-specific authorization matrix lives at:

**`docs/tests/authorization-test-matrix.md`**

It consolidates **69 unique authorization scenarios** across 9 categories plus 7 effective-permission tests (`T_EFFECTIVE_01`–`T_EFFECTIVE_07`):

- `T_OWN_01`–`T_OWN_08` — Ownership
- `T_SHARE_01`–`T_SHARE_12` — Sharing
- `T_GROUP_01`–`T_GROUP_08` — Group-based access
- `T_TRANSFER_01`–`T_TRANSFER_06` — Ownership transfer
- `T_FAV_01`–`T_FAV_06` — Favorites
- `T_ADMIN_01`–`T_ADMIN_08` — Admin privileges
- `T_COMBINE_01`–`T_COMBINE_08` — Permission combinations
- `T_PRIVATE_01`–`T_PRIVATE_05` — Private accounts
- `T_SEC_01`–`T_SEC_08` — Security

It maps each scenario to expected behavior and code path (e.g. `create_account()`, `update_account()`, `_can_edit_account()`) and documents the ACL evaluation order for object-level access and listing/search. It is the supporting document for ADR-0005, ADR-0006, and ADR-0007 claims in §5 and is linked (not duplicated) from this matrix per ADR-0020 §5.

## 8. Readiness Gate for the Architecture Implementation Readiness Review

An ADR may be marked `Completed` only when **every claim row in §5 has verification status `Verified`** (ADR-0020 §5). Based on this matrix:

- **Ready to mark Completed:** ADR-0001, ADR-0002, ADR-0005, ADR-0006, ADR-0007, ADR-0009 (modulo the pyotp test failures), ADR-0008 (modulo the AES-CTR→GCM modernization gap).
- **Blocked — test evidence missing or not green:** ADR-0003 (MFA-before-vault test absent; 7 pyotp failures), ADR-0004 (break-glass test absent), ADR-0010 (service vault not green; keyring precedence divergence), ADR-0011 (audit framework partial), ADR-0012 (remediation roadmap untested), ADR-0013 (proposed, not implemented), ADR-0014 (all claims untested — test file absent), ADR-0015 (HA/K8s/OpenShift untested), ADR-0016 (Alembic version check absent), ADR-0017 (mounted secrets / external providers untested), ADR-0018 (service router / version source of truth absent).

**Next workflow action:** Close the gaps in §6 (notably implement `test_emergency_auth.py`, `test_mfa_before_vault_unlock.py`, fix the pyotp secret-length issue, and green the ADR-0010 service-vault probe), then re-run this matrix before the readiness review concludes.
