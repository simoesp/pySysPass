# ADR-0010 — Service Accounts, Workload Identity and Automated Credential Retrieval

## Status

**Status:** Accepted

## Context

pySysPass must support non-interactive integrations (CI/CD, Ansible, monitoring, backup automation) while maintaining strict authorization boundaries. This ADR establishes a hybrid model with dedicated service identities, scoped service tokens, and encrypted service vault contexts.

## Decision

### 1. Service Account Model

**Service Account as Distinct Identity Type:**

Service accounts are distinct from human users, intended for non-interactive integrations.

**Service Account Properties:**
- `service_id`: UUID (hashed, not secret)
- `service_name`: Human-readable name
- `owner_id`: Human user or team managing the service account
- `purpose`: Documented use case
- `scopes`: Array of permitted operations
- `enabled/disabled`: State flag
- `created_at`, `updated_at`: Timestamps
- `last_used_at`: Last request timestamp
- `audit_history`: Log of operations

**Not Automatic:**
- ❌ No inherited admin privileges
- ❌ No interactive UI authentication
- ❌ No default credential disclosure access

### 2. Authentication Paths

**Three Distinct Paths:**

| Path | Actor | Mechanism | JWT Claims |
|------|-------|-----------|------------|
| **Human User** | Interactive users | Username/password + MFA | `sub`, `sid`, `jti`, `exp`, `azp` |
| **Service Account** | Non-interactive integrations | Service token | `sub`, `sid`, `jti`, `exp`, `svc` |
| **Legacy PHP** | PHP integrations | Original API auth | `user_id`, `username`, `mpass` |

**Service Token:**
- Cryptographically random 64-char hex secret
- Hashed in database (bcrypt)
- One-time disclosure on creation
- Configurable expiration (90 days default)
- Scope-limited (read, write, delete, export, admin)
- Resource-restricted (optional)

### 3. Cryptographic Bootstrap

**Service Vault Context Model:**

```
┌─────────────────────────────────────────────────────────────┐
│ Service Token (AuthTokenMetadata)                            │
│   ├─ service_id (hashed)                                     │
│   ├─ owner_id                                                │
│   ├─ scopes, resource_restrictions                           │
│   ├─ created_at, expires_at                                  │
│   └─ last_used_at                                            │
├─────────────────────────────────────────────────────────────┤
│ Service Vault Context (encrypted, server-side)               │
│   └─ Encrypted with: SERVICE_VAULT_KEY (env var)              │
│       ├─ service_id                                          │
│       ├─ master_password (encrypted)                         │
│       ├─ service_key (encrypted)                             │
│       └─ vault_context_version                               │
├─────────────────────────────────────────────────────────────┤
│ Authorization Check (per request)                            │
│   ├─ Validate service token (signature + expiration)         │
│   ├─ Check service identity (not expired/revoked)            │
│   ├─ Verify scopes match operation                           │
│   ├─ Check resource restrictions                              │
│   ├─ Verify authorization (ACL, private accounts)            │
│   └─ Decrypt service vault context (if needed)               │
└─────────────────────────────────────────────────────────────┘
```

**Key Properties:**
- ✅ Service vault context encrypted separately (no master password exposure)
- ✅ Service key stored in environment variable (not database)
- ✅ On-demand decryption (no persistent plaintext)
- ✅ Time-bound access (context expires)
- ✅ Revocable (service context can be invalidated)
- ✅ Audit trail for all service operations

### 4. Service Account Permissions

**Capability Matrix:**

| Capability | Default | Description |
|------------|---------|-------------|
| Account discovery | ✅ Allow | List/search accounts (metadata only) |
| Account metadata retrieval | ✅ Allow | View account details (no password) |
| Credential disclosure | ❌ Deny | Requires explicit scope |
| Credential creation | ❌ Deny | Requires write scope |
| Credential modification | ❌ Deny | Requires write scope |
| Credential rotation | ❌ Deny | Requires write scope |
| Credential deletion | ❌ Deny | Requires delete scope |
| Credential export | ❌ Deny | Requires export scope |
| Administrative operations | ❌ Deny | Requires admin scope |

**Scope Definitions:**

| Scope | Permissions | Use Case |
|-------|-------------|----------|
| `read` | Account metadata only | Monitoring, discovery |
| `write` | Create/edit/delete accounts | Automation, bulk operations |
| `export` | Read + export credentials | Backup, migration |
| `admin` | All operations + token management | Service administration |

**Private Account Protection:**
- Service accounts obey ADR-0007 private account restrictions
- No bypass of owner/ACL requirements
- Service context does not override authorization

### 5. Service Vault Context Lifecycle

**Context Storage:**
- Server-side encrypted storage (`data/service_vaults.json` or DB-backed)
- Encrypted with `SERVICE_VAULT_KEY` (env var, never DB)
- Per-service context (not shared)

**Context Expiration:**
- Absolute lifetime: 8 hours (configurable per service)
- Inactivity timeout: 4 hours (configurable)
- Revoked on: Service token expiration, service context revocation, master password rotation

**Context Renewal:**
- Automatic renewal on request (within lifetime)
- Requires valid service token and authorization
- Does not extend absolute lifetime
- No indefinite access

### 6. Legacy Master Password API (Compatibility Mode)

**Restricted Legacy Mechanism:**

Legacy PHP integrations may use master password parameter, but:

- ❌ Disabled by default for new integrations
- ✅ Explicit administrative enablement required
- ✅ TLS-protected transport mandatory
- ✅ No secrets in URLs or query strings
- ✅ No logging of master password
- ✅ Strict request validation
- ✅ Rate limiting (10 requests/minute)
- ✅ Documented security warnings
- ✅ Auditable usage
- ✅ Migration path documented

**Requirements:**
- `master_password` parameter in request body
- TLS 1.2+ required
- Request body only (not URL)
- No master password in logs or telemetry
- Clear deprecation warnings

### 7. Secret Zero Problem

**Explicit Documentation:**

> **The secret-zero problem:** An automated integration needs an initial trusted credential to authenticate to pySysPass. pySysPass can reduce the number of credentials distributed (service tokens instead of master passwords), but it cannot eliminate the need for initial trust establishment.

**Mitigation Strategies:**
1. **Service token distribution**: One-time secret disclosure, secure channel required
2. **Service key management**: `SERVICE_VAULT_KEY` in environment, not code
3. **Credential rotation**: Service tokens rotated periodically
4. **Strong initial secrets**: Minimum 32 characters, cryptographically random
5. **Secure storage**: Environment variables, secret management tools

**Future Enhancements (Optional):**
- Mutual TLS authentication
- OIDC workload identity
- Short-lived federated credentials
- CI/CD identity federation
- External identity providers

### 8. Failure Handling

**Fail Securely:**

| Condition | Action |
|-----------|--------|
| Service identity disabled | Reject request |
| Token expired or revoked | Reject request |
| Insufficient scope | Reject request |
| Missing resource authorization | Reject request |
| Service vault context expired | Reject request |
| Master password rotation | Invalidate service context |
| Session/token state unavailable | Reject request (no fallback) |
| Cryptographic verification failure | Reject request |

**No fallback to:**
- ❌ Unrestricted access
- ❌ Legacy authentication
- ❌ Global administrator context
- ❌ Plaintext master password retrieval

### 9. Audit Requirements

**Required Audit Events:**

| Event | Fields |
|-------|--------|
| Service account creation | `service_id`, `owner_id`, `purpose`, `scopes`, `created_at`, `actor` |
| Service account deletion | `service_id`, `owner_id`, `reason`, `deleted_at`, `actor` |
| Service account disable | `service_id`, `owner_id`, `reason`, `disabled_at`, `actor` |
| Token creation | `service_id`, `token_id`, `scopes`, `expires_at`, `created_at`, `actor` |
| Token revocation | `service_id`, `token_id`, `reason`, `revoked_at`, `actor` |
| Token rotation | `service_id`, `token_id`, `old_token_id`, `new_token_id`, `rotated_at`, `actor` |
| Scope modification | `service_id`, `token_id`, `scopes_before`, `scopes_after`, `modified_at`, `actor` |
| Resource permission change | `service_id`, `token_id`, `resource_id`, `permission_before`, `permission_after`, `modified_at`, `actor` |
| Cryptographic context provisioning | `service_id`, `context_id`, `provisioned_at`, `expires_at`, `actor` |
| Vault context renewal | `service_id`, `context_id`, `renewed_at`, `expires_at`, `actor` |
| Credential retrieval | `service_id`, `token_id`, `credentials_count`, `retrieved_at`, `outcome` |
| Credential modification | `service_id`, `token_id`, `credential_id`, `modified_at`, `outcome` |
| Failed authentication | `service_id`, `token_id`, `attempted_at`, `error` |
| Failed authorization | `service_id`, `token_id`, `resource_id`, `requested_operation`, `attempted_at`, `error` |
| Legacy master password API usage | `service_id`, `token_id`, `usage_count`, `last_used_at`, `actor` |

**Audit Properties:**
- ✅ Identify service account (never secret token)
- ✅ Non-secret token identifier
- ✅ Requested operation
- ✅ Affected resource
- ✅ Timestamp
- ✅ Outcome
- ❌ Never record credential values
- ❌ Never record token secrets
- ❌ Never record master passwords

### 10. Implementation Tables

**New Tables (Python-native only):**

**`AuthTokenMetadata`**: Service token metadata
```sql
CREATE TABLE AuthTokenMetadata (
    id INT PRIMARY KEY AUTO_INCREMENT,
    service_id VARCHAR(64) NOT NULL,
    token_id VARCHAR(64) NOT NULL,
    owner_id INT NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    scopes JSON NOT NULL,
    resource_restrictions JSON,
    last_used_at DATETIME,
    revoked BOOLEAN DEFAULT FALSE,
    revoked_at DATETIME,
    revoker_id INT,
    revocation_reason TEXT,
    UNIQUE KEY uk_service_token (service_id, token_id),
    INDEX idx_owner_id (owner_id),
    INDEX idx_created_at (created_at),
    INDEX idx_expires_at (expires_at),
    INDEX idx_revoked (revoked),
    CONSTRAINT fk_owner FOREIGN KEY (owner_id) REFERENCES User(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

**`AuthTokenMetadataRevocationLog`**: Token revocation history
```sql
CREATE TABLE AuthTokenMetadataRevocationLog (
    id INT PRIMARY KEY AUTO_INCREMENT,
    service_id VARCHAR(64) NOT NULL,
    token_id VARCHAR(64) NOT NULL,
    revoked_at DATETIME NOT NULL,
    revoker_id INT NOT NULL,
    revocation_reason TEXT,
    INDEX idx_service_id (service_id),
    INDEX idx_revoked_at (revoked_at),
    CONSTRAINT fk_revoker FOREIGN KEY (revoker_id) REFERENCES User(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

**`ServiceVaultContext`**: Encrypted service vault context (stored encrypted in DB)
```sql
CREATE TABLE ServiceVaultContext (
    id INT PRIMARY KEY AUTO_INCREMENT,
    service_id VARCHAR(64) NOT NULL,
    context_id VARCHAR(64) NOT NULL,
    encrypted_context VARBINARY(8192) NOT NULL,
    encrypted_with_key VARBINARY(64) NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    last_used_at DATETIME,
    revoked BOOLEAN DEFAULT FALSE,
    revoked_at DATETIME,
    UNIQUE KEY uk_service_context (service_id, context_id),
    INDEX idx_service_id (service_id),
    INDEX idx_created_at (created_at),
    INDEX idx_expires_at (expires_at),
    INDEX idx_revoked (revoked)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

**Existing Tables (Modified):**

**`Config`**: Add service vault key
```sql
ALTER TABLE Config ADD COLUMN service_vault_key VARBINARY(128);
ALTER TABLE Config ADD COLUMN service_vault_key_encrypted BOOLEAN DEFAULT FALSE;
```

**`AuthToken`**: Legacy tokens remain unchanged
```sql
-- No changes to legacy PHP-compatible tokens
-- New service tokens stored in AuthTokenMetadata
```

### 11. Service Account Creation Flow

```
1. Admin creates service account via API:
   POST /api/v1/service-accounts
   {
     "service_name": "ci-cd-pipeline",
     "owner_id": 5,
     "purpose": "GitHub Actions CI/CD integration",
     "scopes": ["read", "write"],
     "resource_restrictions": {
       "groups": ["developers"],
       "exclude_private": true
     }
   }

2. Server creates AuthTokenMetadata entry:
   - Generates service_id (UUID)
   - Creates service token (64-char hex)
   - Hashes token for storage
   - Stores in AuthTokenMetadata

3. Server creates ServiceVaultContext:
   - Encrypts master password with SERVICE_VAULT_KEY
   - Encrypts service key with SERVICE_VAULT_KEY
   - Stores in ServiceVaultContext

4. Server sends response:
   {
     "service_id": "svc_abc123",
     "service_token": "5f3a8b2c9d1e4f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a"
   }
   (one-time disclosure only)

5. Admin distributes service token via secure channel:
   - Secure file transfer
   - Password manager
   - Encrypted message
   - Not in email/logs

6. Integration uses service token:
   Authorization: Bearer {service_token}
   All subsequent requests validated server-side
```

### 12. Service Token Usage Flow

```
1. Integration makes request:
   POST /api/v1/accounts
   Authorization: Bearer {service_token}
   {
     "action": "read_accounts",
     "scope": "read"
   }

2. Server validates:
   a. JWT signature (SECRET_KEY)
   b. Token not expired
   c. Service identity valid (not revoked/expired)
   d. Scopes match requested operation
   e. Resource restrictions checked
   f. Private account restrictions enforced

3. Server checks service vault context:
   a. Context not expired
   b. Context not revoked
   c. Decrypt context with SERVICE_VAULT_KEY
   d. Verify authorization

4. Server processes request:
   a. Read credentials from database
   b. Decrypt with service vault context
   c. Return to client

5. Server logs audit event:
   - service_id, token_id, operation, resource, outcome
   - Updates last_used_at
   - Checks context expiration
```

### 13. Service Vault Context Rotation

**On Master Password Rotation:**
1. Mark all service vault contexts as invalid
2. Service tokens remain valid (identity unchanged)
3. Service context must be re-established
4. Next request: New context created with new master password
5. Context expires after 4 hours of inactivity

**On Service Key Change:**
1. Re-encrypt all service vault contexts with new key
2. Rotate SERVICE_VAULT_KEY environment variable
3. Old key deprecated (not deleted immediately)
4. Grace period for key rotation

**On Context Expiration:**
1. Context invalidated automatically
2. Next request creates new context
3. Old context not reused
4. Audit log records new context creation

### 14. Security Properties

| Property | Status | Description |
|----------|--------|-------------|
| Service identity authentication | ✅ | Token validates service identity |
| Scope enforcement | ✅ | Scopes checked per request |
| Resource restrictions | ✅ | Resource-level ACL enforced |
| Private account protection | ✅ | ADR-0007 restrictions apply |
| Time-bound access | ✅ | Context expires, no indefinite access |
| Revocation | ✅ | Immediate revocation supported |
| Audit trail | ✅ | All operations logged |
| No master password exposure | ✅ | Encrypted vault context |
| Secure failure | ✅ | Fail securely on all errors |
| Legacy compatibility | ✅ | Original PHP integrations supported |

### 15. Known Limitations

| Limitation | Description | Mitigation |
|------------|-------------|------------|
| Secret-zero problem | Initial credential required | Secure distribution procedures |
| SERVICE_VAULT_KEY exposure | Key in environment | Secure environment management |
| Context encryption key | Same key for all services | Domain separation via service_id |
| Legacy token plaintext | Legacy tokens in plaintext | Migration to Python-native tokens |

### 16. Consequences

### Operational

- Service accounts require initial secure setup
- SERVICE_VAULT_KEY must be managed securely
- Service tokens distributed via secure channel
- Regular rotation of service tokens required
- Audit logs reviewed regularly

### Development

- Service account API endpoints created
- Service vault context management implemented
- Token hashing and verification added
- Scope enforcement in authorization layer
- Audit logging integrated

### Security

- Reduced credential exposure (service tokens vs master passwords)
- Better audit trail for service operations
- Time-bound service access
- Independent revocation capability
- Private account protection maintained

## References

- `docs/adr/0003-identity-authentication-mfa-and-cryptographic-unlocking.md`
- `docs/adr/0005-authorization-access-control-and-administrator-privilege-boundaries.md`
- `docs/adr/0007-effective-permissions-acl-precedence-and-conflict-resolution.md`
- `docs/adr/0008-encryption-architecture-master-password-and-cryptographic-key-lifecycle.md`
- `docs/adr/0009-session-architecture-api-token-lifecycle-and-server-side-vault-context.md`
- `app/models/account.py`: AuthToken model
- `app/services/auth_service.py`: Authentication logic

## Related Documents

- `docs/security/policy.md`: Security requirements
- `docs/backup-recovery.md`: Recovery procedures
- `docs/installation.md`: Environment setup
- `scripts/php-interop-stack.sh`: PHP interoperability tests

## 17. Amendment — Service Vault Key Hierarchy and Authoritative-Key Precedence

**Status of this amendment:** Accepted. Records the coordinator decision posted on IMPL-010 (2026-11-27 05:2x WET) and the implemented key hierarchy (IMPL-013/IMPL-014). This amendment supersedes the key-management statements in ADR-0010 §§3, 5, 12c and 13 as shown below; those sections remain in force for everything else, and are not renumbered or silently rewritten.

### 17.1 Why this amendment

IMPL-013/IMPL-014 implemented a versioned service vault keyring with per-service DEKs (`app/core/service_vault_keyring.py`), but ADR-0010 §§3, 5, 12c and 13 mention only `SERVICE_VAULT_KEY` (env var) and contain no keyring language. The code comment "per ADR-0010 §3/§13" therefore overstated the accepted text. This amendment closes the gap explicitly with before/after text, rather than silently rewriting the accepted sections.

### 17.2 Authoritative-key precedence (decision)

- `SERVICE_VAULT_KEY` from environment or settings is authoritative when no keyring is explicitly configured.
- A keyring is additive and opt-in only: it is used only when explicitly configured (`SERVICE_VAULT_KEYRING_PATH` or a keyring file at a default path), and it must not silently override `SERVICE_VAULT_KEY`.
- No silent precedence override: the resolution order and which source won must be observable, not implicit.

### 17.3 Implemented resolution order (observed in code)

`app/core/service_vault_crypto.resolve_service_vault_key()` resolves: explicit `key` override → keyring current master key (when a keyring file exists and is readable) → settings `SERVICE_VAULT_KEY` → environment `SERVICE_VAULT_KEY`.

**Divergence (unresolved — recorded explicitly, not silently reconciled):** the implementation gives an existing keyring file precedence over `SERVICE_VAULT_KEY`, i.e. a silent precedence override contrary to the decision in 17.2. Owner: IMPL-010 / key-hierarchy owner. Verification status: Not Verified (see 17.6).

### 17.4 Before / After

**§3 Cryptographic Bootstrap (diagram):**
- Before: `│   └─ Encrypted with: SERVICE_VAULT_KEY (env var)`
- After: `│   └─ Encrypted with the service vault root key: SERVICE_VAULT_KEY (env var/settings) when no keyring is explicitly configured; otherwise the keyring's current master key. Keyring is additive and opt-in; never stored in the database.`

**§5 Service Vault Context Lifecycle — Context Storage:**
- Before: `- Encrypted with \`SERVICE_VAULT_KEY\` (env var, never DB)`
- After: `- Encrypted with the service vault root key: \`SERVICE_VAULT_KEY\` from environment/settings when no keyring is explicitly configured; otherwise the keyring's current master key (keyring additive and opt-in). Never stored in the database.`

**§12 Service Token Usage Flow (step c):**
- Before: `c. Decrypt context with SERVICE_VAULT_KEY`
- After: `c. Decrypt context with the service vault root key (SERVICE_VAULT_KEY env/settings, or the keyring's current master key when a keyring is explicitly configured)`

**§13 Service Vault Context Rotation — On Service Key Change:**
- Before: `2. Rotate SERVICE_VAULT_KEY environment variable`
- After: `2. Rotate the service vault root key: add a new master key version to the keyring and rewrap all per-service DEKs with it (`rotate_master_key` + `rewrap_all_service_deks`); the old key is retained for historical context decryption. When no keyring is configured, rotate the SERVICE_VAULT_KEY environment variable.`

### 17.5 Rotation / DEK wrapping semantics

- Root key: versioned keyring (JSON), current plus retained historical key versions; keyring file protected with 0400 permissions.
- Per-service DEK: randomly generated 32-byte DEK wrapped with AES-256-GCM under a master key version; HKDF domain separation (`pysyspass-service-dek-wrap-v1`, salt = service ID); AAD `dek-wrap|<service_id>`; wrapping key recorded as `wrapped_with_key_id`.
- Independent rotation: per-service DEKs rotatable independently of the master key; master key rotation rewraps all DEKs and retains old versions.
- Single-shot seals: nonce-sealed contexts are one-time readable; the seal nonce registry is consumed on first open.

### 17.6 Test-isolation requirement

Tests must use a private keyring path (`SERVICE_VAULT_KEYRING_PATH` pointed at a temp file), reset the keyring/path module caches, and clear the single-shot seal nonce registry between tests, so an ambient deployment keyring cannot silently override the `SERVICE_VAULT_KEY` under test and DEK/seal state cannot leak across tests. Implemented in `tests/conftest.py` (`isolated_service_vault_state`).

### 17.7 Evidence (executed-test receipt; verification not claimed from documentation alone)

- `tests/test_impl010_probe.py` (IMPL-010 probe against IMPL-014's hierarchy): runs and fails with `ServiceVaultDecryptError: No DEK found for service` on the oneshot round-trip — the empty-id lookup failure mode documented in the probe's own docstring. The probe is not green; the precedence path is therefore **not verified**.
- Service-vault test files run this cycle (`test_impl010_probe.py`, `test_service_vault_context.py`, `test_service_vault_forward_security.py`, `test_service_vault_operator_bootstrap.py`): not green in this environment (53 failed, 2 passed), including fixture-setup failures in `isolated_service_vault_state`. Verification status: **Not Verified**.

### 17.8 References

- `app/core/service_vault_crypto.resolve_service_vault_key` (implemented resolution order)
- `app/core/service_vault_keyring` (keyring, DEK wrap/rotate)
- `tests/conftest.py` `isolated_service_vault_state` (test isolation)
- Coordinator decision on IMPL-010 (2026-11-27 05:2x WET)

## 18. Amendment — AIRR §4 Provisioning Model (Proposed)

**Status of this amendment:** **Proposed**. This amendment records the provisioning model defined in AIRR §4 (owner ruling 2026-11-27 §3/§4) as a proposal for owner approval in task `t_9717d257`. Nothing in this section is implemented; it is a documentation and architectural-decision proposal only. Implementation is gated behind feature flags per AIRR §11 and requires explicit owner approval. This amendment is consistent with accepted ADR-0010 (§5, §13, §17), ADR-0017, Q1(a), Q2-modified(a) and D-a (explicit `SERVICE_VAULT_KEY_SOURCE`).

### 18.0 New Glossary Terms (Proposed for GLOSSARY.md)

The following terms are defined here for this proposal. On approval they will be added to `GLOSSARY.md` under the appropriate sections with source `ADR-0010 §18`.

| Term | Definition | Status |
|------|------------|--------|
| **Provisioning Authority** | The human role allowed to grant a *Service Account* access to vault material. It is an administrator with an unlocked vault session (password plus MFA, then vault unlock), acting for themselves, never through a service token. | Proposed |
| **Provisioning Grant** | A persisted, versioned authorization record that binds one *Service Account* to (a) a grant envelope, (b) the master-password version it was sealed under, (c) the root-key version, (d) an absolute expiry, and (e) the granting authority. It is the only durable source from which a *Service Vault Context* may be derived. | Proposed |
| **Grant Envelope** | The master password sealed with AES-256-GCM under the per-service DEK (ADR-0010 §17.5). The DEK is wrapped by the root key. The AAD binds service id, grant id, master version and root-key version. | Proposed |
| **Grant State** | The lifecycle state of a Provisioning Grant: `active`, `expired`, `revoked`, or `superseded`. Grants are never edited in place; a change means a new grant. | Proposed |
| **Re-seal (on rotation)** | The operation of re-encrypting a Grant Envelope under a new master-password version within the same transaction as the master-password rotation, preserving the grant's scopes, expiry, and authority. | Proposed |
| **Compromise-Disable** | Disabling a service identity with the additional semantic that its grants are revoked (DECISION 4), requiring a fresh provisioning act to re-enable. Distinguished from an administrative pause. | Proposed |
| **Absolute Provisioning Expiration** | The hard `not_after` timestamp on a Provisioning Grant. Nothing can make a grant valid past this point; it is enforced on every derivation, not only at creation. | Proposed |
| **Master-Material Acquisition** | The process by which the server learns the master password only from the granting authority's live unlocked session — never from a request body, configuration, or logs. | Proposed |
| **Persisted Cryptographic Authorization** | The property that a Provisioning Grant is both authorization and key material in one authenticated record; tampering with any bound field makes the envelope unopenable. | Proposed |
| **Context Derivation** | The on-demand creation of a *Service Vault Context* from a currently valid grant, by a currently valid token with the required scope, for a currently enabled identity. The context never outlives its grant. | Proposed |
| **Renewal Authorization** | The distinction between context renewal (within absolute lifetime, token-scoped) and grant renewal (a provisioning act requiring human authority). | Proposed |
| **Service-Token Revocation** | The act of revoking a token, which invalidates every context derived through it at once, fail-closed, while the grant itself survives. | Proposed |
| **Service-Identity Disabling** | The act of disabling an identity, which blocks all its tokens, contexts, and grant derivations immediately. Re-enabling restores tokens but does not revive contexts. | Proposed |
| **Master-Password Rotation (P-9 follow-on)** | The human admin act (`MasterPasswordRotation.rotate`) that invalidates all affected contexts; tokens survive; contexts must be re-established. A grant sealed under master version *n* can never yield a context after rotation to *n+1*. | Proposed |
| **Root-Key Rotation** | The operator procedure of adding a new root key version, rewrapping all DEKs (`rewrap_all_service_deks`), verifying, then retiring the old version after a grace period. Grant envelopes are unchanged because they are under DEKs. | Proposed |
| **Restart Recovery** | The invariant that a restart never creates, regenerates, or destroys keys, grants, or contexts. After restart, every context is either verifiably valid or unusable. | Proposed |
| **Compromise Containment** | The pre-defined, bounded containment action for each kind of compromise, executable by a human within minutes, none requiring destruction of sealed data. | Proposed |
| **Documented Limitation** | The property that a *Service Vault Key* (master-bearing grant) contains the global master password; exposing one service exposes every credential in the vault. This is the limitation that scoped account-key grants (M1) aim to reduce. | Proposed |

### 18.1 Provisioning Authority

**Domain Invariant:** Every *Provisioning Grant* is created by a human administrator in an MFA-verified, vault-unlocked session. No service token, service account, cron job, or agent can create, extend, or widen a grant. (Consistent with ADR-0010 §5 "human authority"; ADR-0005 admin boundaries; ADR-0003 layered auth.)

**Authorization Boundary:** `POST /api/v1/service-accounts/{id}/grants` requires the `admin` role (ADR-0005/0007), a fresh MFA assertion, and a vault-unlocked human session (`master_pass` present in that session only). Service-token principals receive 403 before any processing. Checked in the API layer before any domain logic.

**Lifecycle Behaviour:** A grant is created as `active` and ends as `expired`, `revoked`, or `superseded`. Grants are never edited in place; a change means a new grant with a new `grant_id`. The previous grant becomes `superseded`.

**Failure Semantics (Fail Closed):** Without MFA, vault unlock, or the admin role, the request is refused and audited (ADR-0011). Nothing is persisted. No partial grant is created.

**Recommended Implementation:** Single administrator may grant (Option A).
- **DECISION 1 (open):** Single administrator (recommended) vs **two-person rule**, where one admin proposes and a second approves within a TTL. The two-person rule is the stronger control for `export`/`admin` scopes. Recommendation: two-person rule for `export` and `admin` scopes only; single admin for `read`/`write`. **Not resolved here — owner decision in `t_9717d257`.**

**Consistency Check:** ADR-0010 §11 step 3 says "Server creates ServiceVaultContext: Encrypts master password with SERVICE_VAULT_KEY" at creation time. This amendment replaces that with "creation plus an explicit grant" — the grant is the durable authorization; the context is derived on demand.

### 18.2 Master-Material Acquisition

**Domain Invariant:** The server learns the master password only from the granting authority's live unlocked session. It is never typed into a service request, read from configuration, or recovered from logs. (Consistent with ADR-0010 §3 "no persistent plaintext"; ADR-0008 master password lifecycle; Q1(a) — no master material in API.)

**Authorization Boundary:** The grant endpoint takes master material from the server-side session vault context of the authenticated admin. It is never part of the request body. Checked by the domain service at grant creation time.

**Lifecycle Behaviour:** The material is held only long enough to seal the *Grant Envelope*, then zeroised where the runtime allows. It is never persisted in plaintext.

**Failure Semantics (Fail Closed):** If the session is not unlocked, the request is refused. If the master hash check fails (a stale session after rotation), the request is refused.

**Recommended Implementation:** Implement as above. This is consistent with ADR-0010 §3 and Q1(a).

### 18.3 Persisted Cryptographic Authorization

**Domain Invariant:** A grant is authorization and key material in one authenticated record. Tampering with any bound field (service, scopes, expiry, versions) makes the envelope unopenable. (Consistent with ADR-0010 §17.5 AEAD wrapping; ADR-0008 authenticated encryption.)

**Authorization Boundary:** Only the service-vault domain service reads grant envelopes. The API layer never sees them. Enforced by module boundaries.

**Lifecycle Behaviour:** Storage depends on the keyring backend (Q2). With the file backend, grant metadata is in the DB and envelopes are in the DB, encrypted under DEKs from the file keyring. With the DB-wrapped backend, wrapped DEKs and envelopes are in the DB under an ADR-0008 authenticated schema, and the root key stays outside the DB. A `service_vault_grants` table is added with an Alembic migration registered as a pySysPass-only extension table (ADR-0016 registry).

**Failure Semantics (Fail Closed):** An AEAD failure means the grant is unusable: affected operations are unavailable (Q1) and an audit event is written. The record is never deleted automatically.

**Recommended Implementation:** Add `service_vault_grants` table (Alembic migration, extension schema). Envelopes stored in DB under per-service DEKs.

### 18.4 Context Derivation from Provisioning Grants

**Domain Invariant:** A *Service Vault Context* exists only if it is derived from a currently valid grant, by a currently valid token with the required scope, for a currently enabled identity. It never outlives its grant. (Consistent with ADR-0010 §5 context lifetime; ADR-0009 server-side vault context.)

**Authorization Boundary:** `POST .../auth` checks token, identity, scope (P-4), grant state and expiry, then opens the envelope and creates the context. Checked in the domain service on every derivation request.

**Lifecycle Behaviour:** A context has an 8 h absolute and a 4 h idle lifetime, capped at the grant's own expiry. Its `grant_id` is recorded on the context.

**Failure Semantics (Fail Closed):** Any failed check returns 401 or 403 with no material, and an audit event (SEC-A1/A2 per ADR-0011).

**Recommended Implementation:** Implement as above. Contexts keep using IMPL-042's forward-secure seal, with one-time-readable nonce seals (ADR-0010 §17.5).

### 18.5 Renewal Authorization

**Domain Invariant:** Renewing a context never extends its grant. Renewing a grant is a provisioning act, governed by §18.1. (Consistent with ADR-0010 §5 "does not extend absolute lifetime".)

**Authorization Boundary:** Context renewal needs a valid token and is only possible within the context's absolute lifetime (§5). Grant renewal is the admin endpoint from §18.1.

**Lifecycle Behaviour:** Each grant renewal issues a new grant id; the previous grant becomes `superseded`.

**Failure Semantics (Fail Closed):** Renewal attempts after expiry are refused. Requests that would lengthen the absolute expiry are refused.

**Recommended Implementation:** 
- **DECISION 2 (open):** Automatic grant renewal allowed? Recommendation: **No**. Grant renewal always needs a human authority, with notifications before expiry. **Not resolved here — owner decision in `t_9717d257`.**

### 18.6 Absolute Provisioning Expiration

**Domain Invariant:** Every grant has a hard `not_after`. Nothing can make a grant valid past it. (Consistent with ADR-0010 §5 absolute lifetime; ADR-0008 key lifecycle.)

**Authorization Boundary:** Enforced in the domain service on every derivation, not only at creation.

**Lifecycle Behaviour:** At `not_after` the grant becomes `expired` and its live contexts are invalidated by the same mechanism as revocation.

**Failure Semantics (Fail Closed):** Clock or state unavailable means refusal (ADR-0010 §8 "no fallback").

**Recommended Implementation:**
- **DECISION 3 (open):** Maximum grant lifetime. Recommendation: default **30 days**, maximum **90 days** (matching the token default in §2), and a configurable lower value. **Not resolved here — owner decision in `t_9717d257`.**

### 18.7 Service-Token Revocation

**Domain Invariant:** Revoking a token revokes every context derived through it, at once and fail-closed. The grant itself survives, because grants belong to the identity, not to one token. (Consistent with ADR-0010 §5 revocation; ADR-0011 audit.)

**Authorization Boundary:** The owner or an admin revokes through the token-management API. A service cannot revoke another service's tokens. Checked in the token revocation endpoint.

**Lifecycle Behaviour:** `revoke` is one transaction: mark the token revoked, then invalidate its contexts through IMPL-042's revocation primitive.

**Failure Semantics (Fail Closed):** If context invalidation fails, the token revocation fails too, so a revoked token never leaves a live context behind. TEST-020 already pins that revocation removes the context.

**Recommended Implementation:** Implement as above.

### 18.8 Service-Identity Disabling

**Domain Invariant:** Disabling an identity blocks all of its tokens, contexts, and grant derivations immediately. Re-enabling restores the tokens but **does not** revive contexts. (Consistent with ADR-0010 §4 enabled/disabled flag; ADR-0005 admin boundaries.)

**Authorization Boundary:** Admin only. The identity state is checked on every request (§12 step 2c in ADR-0010).

**Lifecycle Behaviour:** Disable invalidates contexts; grants stay `active` but cannot be used while the identity is disabled. Enable then requires a fresh derivation.

**Failure Semantics (Fail Closed):** Identity state unavailable means refusal.

**Recommended Implementation:**
- **DECISION 4 (open):** Should disabling also **revoke** grants, so that re-enabling needs a re-grant? Recommendation: **Yes** for disables flagged as compromise-related (§18.12), and **No** for administrative pauses. **Not resolved here — owner decision in `t_9717d257`.**

### 18.9 Master-Password Rotation (P-9 Follow-on)

**Domain Invariant [C] (ADR-0010 §5, §13; ratified 2026-11-28):** Rotation invalidates all affected contexts, tokens survive, and contexts must be re-established. **Additional invariant:** A grant sealed under master version *n* can never yield a context after rotation to *n+1*. (Consistent with ADR-0010 §13; ADR-0008 master password rotation.)

**Authorization Boundary:** Rotation is a human admin act (`MasterPasswordRotation.rotate`) that already holds the old and new master in-session.

**Lifecycle Behaviour (Recommended, "re-seal on rotation"):** In the same transaction as the master swap, the rotating admin's session re-seals **every active grant** under the new master version (one new envelope per grant, carried forward with the same expiry and scopes), and all contexts are invalidated (SEC-P9). The rotation transaction is the one place where provisioning authority and the new master material are both legitimately present.

**Failure Semantics (Fail Closed):** If any re-seal fails, the whole rotation fails and the old master stays authoritative, fail closed. A partial rotation is impossible by construction.

**Recommended Implementation:**
- **DECISION 5 (open), the fresh-grant question:** (a) **re-seal on rotation** (recommended; the services re-authenticate once with their existing tokens); (b) **revoke all grants on rotation**, so every service needs a new human grant (strongest, highest operational cost); (c) **selective**, where the rotating admin picks which grants to carry forward and the rest are revoked. Option (c) is a reasonable later extension of (a). **Not resolved here — owner decision in `t_9717d257`.**

**Re-seal Guarantees (from GOV-002B addendum, Proposed):** Any implementation of 5(a) must satisfy R1–R6: transactional integrity (single DB transaction including master swap, account re-encryption, grant re-seal, context invalidation); only active grants carried forward; interrupted rotation handled by DB rollback; authorization preserved (no widened scopes/expiry/authority); secret handling (old/new master only in rotating admin's in-memory session, zeroised, no secrets in logs/audit); evidence (crash injection tests, no secret leakage, contexts invalidated).

### 18.10 Root-Key Rotation

**Domain Invariant:** Root-key rotation never exposes plaintext DEKs or grants, never deletes the old root key before all DEKs are rewrapped, and is separate from operational-key rotation (Q2). (Consistent with ADR-0010 §17.5; ADR-0017 key rotation.)

**Authorization Boundary:** An operator procedure, not an API. The new root key is added to the read-only source (redeploy, or a new secret version) and `SERVICE_VAULT_KEY_SOURCE` stays explicit (D-a).

**Lifecycle Behaviour:** Add root key *k+1*, rewrap all DEKs (`rewrap_all_service_deks`, ADR-0010 §17.5) in a resumable job, verify, then retire *k* after a grace period. Grant envelopes are unchanged, because they are under DEKs.

**Failure Semantics (Fail Closed):** An interrupted rewrap leaves mixed key versions, which is valid because each wrap records `wrapped_with_key_id`. Startup refuses if a required version is missing. The job resumes idempotently.

**Recommended Implementation:** Implement as above, as part of IMPL-043.

### 18.11 Restart Recovery

**Domain Invariant:** A restart never creates, regenerates, or destroys keys, grants, or contexts (Q1). After a restart, every context is either verifiably valid or unusable. (Consistent with ADR-0010 §8 no fallback; ADR-0009 server-side sessions.)

**Authorization Boundary:** Startup validation, which is D-a plus a key-version presence check.

**Lifecycle Behaviour:** Contexts are short-lived, and the recommendation is to **invalidate all contexts at process start**. Services re-derive from their grants with their tokens, while grants survive restarts. This removes the need for a durable nonce registry (ADR-0010 §17.5) across restarts.

**Failure Semantics (Fail Closed):** If the root key is missing or wrong, startup refuses. If one grant's envelope fails to open, that grant is unusable and audited; the others keep working.

**Recommended Implementation:**
- **DECISION 6 (open):** Invalidate contexts at restart (recommended) vs persist contexts across restarts. Persisting needs durable replay protection for one-time seals. Recommendation: invalidate at start. **Not resolved here — owner decision in `t_9717d257`.**

### 18.12 Compromise Containment

**Domain Invariant:** Each kind of compromise has a bounded, pre-defined containment action that a human can take within minutes, and none of them requires destroying sealed data. (Consistent with ADR-0012 threat model; ADR-0011 audit.)

**Authorization Boundary:** Admin and operator only, and always audited.

**Lifecycle Behaviour (Containment Table):**

| Compromise | Containment |
|------------|-------------|
| Service token leaked | Revoke the token (§18.7). The grant survives; issue a new token. |
| Service host compromised (token plus context material) | Disable the identity with compromise semantics, which revokes its grants (§18.8). **Rotate the master password** (§18.9), because the context held the global master. This is the documented limitation, and the master password must be treated as exposed. |
| DEK compromised | Rotate that service's DEK and re-seal its grant. |
| Root key compromised | Emergency root rotation (§18.10) **and** a master-password rotation. Treat every grant as exposed and revoke all of them (DECISION 5b for this event). |
| Admin session compromised | Revoke every grant created by that admin since the suspected time (grants record the authority, per §18.1), and rotate the master. |

**Failure Semantics (Fail Closed):** Containment actions fail closed. If one cannot complete, the service-account feature is disabled globally (feature flag off), which is still safe because the vault is optional when disabled (Q1).

**Recommended Implementation:**
- **DECISION 7 (open):** Confirm the table above as the containment policy, in particular "service host compromise ⇒ master-password rotation". **Not resolved here — owner decision in `t_9717d257`.**

**Documented Limitation:** A *Service Vault Key* (master-bearing grant) contains the global master password. Exposing one service exposes every credential in the vault. This is the documented limitation that §18.9 addresses via re-seal on rotation, and that Option M1/M3 in §18.13 aim to reduce.

### 18.13 Investigation: Minimizing Dependence on Global Master Material (DECISION 8)

**Finding (code, confirmed):** Under the current model the *Service Vault Context* holds the **global master password** (ADR-0010 §3, §11 step 3). This is what produces the documented limitation: exposing one service exposes every credential in the vault. (Source: `app/core/defuse_compat.py:152,201` — `decrypt_account_pass` first unlocks the per-account `KeyProtectedByPassword` with the master password, then decrypts. PHP sysPass reads the same columns and must keep working.)

**What sysPass compatibility actually requires:** Each account row stores a Defuse ciphertext plus a per-account `KeyProtectedByPassword` in the `key` column. The master password is needed to **unlock a key**, not to decrypt the data itself. Storage format and columns are unchanged.

**Option M1: Scoped Account-Key Grants (recommended to evaluate).** At grant time, the provisioning authority (holding the master) unlocks only the per-account keys inside the service's resource scope (groups, ADR-0007 filters) and seals **those unlocked keys**, not the master, into the grant envelope.

- **Security:** Compromising a service exposes only the accounts in its scope. The documented limitation largely disappears for read-only services.
- **sysPass compatibility:** Fully preserved. Storage format and columns are unchanged, and PHP still uses the master.
- **Master-password rotation:** Rotation re-encrypts every account with a **new** random key (`master_password_rotation.py:101-105` decrypts, then re-encrypts). Account-key grants therefore become stale at rotation, which matches P-9 exactly. Re-sealing (DECISION 5a) is cheap, because the rotation transaction already holds every new per-account key.
- **Limits:** (1) Accounts created or moved into scope after the grant are invisible until the grant is refreshed. A refresh is a provisioning act, so it needs an admin. (2) **Create** operations need the master to protect a new account key. `write` and `export` scopes that create accounts would still need master-bearing grants. **Updating** an existing account's password can reuse its unlocked key, keeping the `key` column unchanged and PHP-compatible. (3) The grant grows with the number of accounts in scope. At 32 bytes per account this is negligible.
- **Fit with accepted ADRs:** Consistent with ADR-0010 §3's "no master password exposure" property, which is in fact better satisfied than today. It changes §11 step 3, which an ADR amendment would record.

**Option M2: Master-Bearing Grants (current model).** The simplest option; it keeps the documented limitation.

**Option M3: Hybrid.** M1 for `read` and `export` scopes (no creation); master-bearing grants only for scopes that create accounts, with the stricter authority from DECISION 1 (the two-person rule).

**Recommendation:** **M3**. It removes the global-master exposure for the common read-only integration case, preserves sysPass compatibility, aligns with P-9, and leaves master-bearing grants only where creation requires them. This is **DECISION 8**, a new decision this investigation raises. It is a proposal only and is not decided here. **Not resolved here — owner decision in `t_9717d257`.**

### 18.14 Decisions Requested (Summary)

| # | Decision | Recommendation |
|---|----------|----------------|
| 1 | Who may grant | Single admin; two-person rule for `export` and `admin` scopes |
| 2 | Automatic grant renewal | No |
| 3 | Grant lifetime | 30 days default, 90 days maximum |
| 4 | Disable semantics | Compromise-disable revokes grants; a pause does not |
| 5 | Re-establishment after rotation | (a) re-seal grants inside the rotation transaction |
| 6 | Contexts across restart | Invalidate at start |
| 7 | Containment table | Approve as written |
| 8 | Master-material minimization | M3 (hybrid: scoped account keys for read/export; master-bearing for create) |

**Consequences on Approval:**
- Cut IMPL-044b: grant table, endpoints and domain service.
- SEC-P9 gains the re-seal step under DECISION 5(a). SEC-P9 as currently scoped (invalidate only) remains valid and lands first.
- IMPL-043 hosts grant envelopes under its DEK storage.
- GLOSSARY.md gains the §18.0 terms.
- §11 step 3 ("encrypts master password with SERVICE_VAULT_KEY" at creation) is replaced by "creation plus an explicit grant".

### 18.15 Inconsistencies Found Against Accepted ADRs

The following inconsistencies were identified when checking the proposal against accepted ADRs. They are recorded here for the owner's attention; they do not block this proposal (which is Proposed) but must be resolved before any implementation.

| # | Inconsistency | Location | Notes |
|---|---------------|----------|-------|
| 1 | **ADR-0010 §11 step 3 vs. Provisioning Grant model** | ADR-0010:443-447 | §11 step 3 says the server creates the ServiceVaultContext at service-account creation time, encrypting the master password with SERVICE_VAULT_KEY. This amendment replaces that with "creation plus an explicit grant" — the grant is created by a provisioning authority *after* service account creation, not automatically at creation. The service account can exist without a grant (no vault access). This is a deliberate change, not a bug, but it diverges from the accepted text. |
| 2 | **ADR-0010 §5 Context Expiration vs. Grant Expiration** | ADR-0010:135-138 | §5 says context expiration triggers "Next request: New context created with new master password" on master rotation. This amendment introduces grants as the durable source; context re-derivation requires a valid grant. If the grant is expired, no context is created. This tightens the model (correctly) but changes the accepted behaviour. |
| 3 | **ADR-0010 §13 Master Password Rotation vs. Re-seal** | ADR-0010:406-411 | §13 says "3. Service context must be re-established. 4. Next request: New context created with new master password" — implying the server can re-create the context without a new human grant. This amendment's DECISION 5(a) makes re-seal explicit and transactional; 5(b) requires a fresh grant. The accepted text is ambiguous on whether a fresh grant is needed. This proposal makes it a decision. |
| 4 | **ADR-0010 §15 "No master password exposure" vs. Current Model** | ADR-0010:436-437 | §15 claims "No master password exposure ✅ Encrypted vault context". However, the current model (§11 step 3) seals the master password into the ServiceVaultContext. If that context is compromised, the master is exposed. The documented limitation (§18.12) acknowledges this. The claim in §15 is therefore aspirational, not achieved. Option M1/M3 in §18.13 would make it true for read/export scopes. |
| 5 | **ADR-0017 V-08 (SERVICE_VAULT_KEY startup validation) vs. Keyring Bootstrap** | ADR-0017:60, 284 | ADR-0017 V-08 notes `SERVICE_VAULT_KEY` is validated at point of use, not startup. This amendment's §18.11 (Restart Recovery) requires startup validation of the root key. With a keyring (Q2), the root key is the keyring's current master key. The bootstrap decision (IMPL-043, ADR-0017 Outstanding Decision T-CFG-05) for multi-replica + OpenShift interaction is still pending. This proposal assumes D-a (explicit SERVICE_VAULT_KEY_SOURCE) but the keyring bootstrap mode is not yet decided. |
| 6 | **ADR-0010 §17.3 Precedence Divergence vs. This Proposal** | ADR-0010:509-513 | §17.3 records an unresolved divergence: keyring file silently overrides SERVICE_VAULT_KEY. This proposal's §18.10 (Root-Key Rotation) and §18.11 assume D-a (explicit SERVICE_VAULT_KEY_SOURCE) and authoritative-key precedence per §17.2. The divergence must be resolved before implementation, or the proposal must explicitly depend on the resolution. |
| 7 | **ADR-0008 Master Password Rotation vs. Grant Re-seal** | ADR-0008 (various) | ADR-0008 describes master password rotation as re-encrypting user vault keys. It does not mention service grants. This amendment adds grant re-seal as part of the same transaction (R1). This is an extension, not a contradiction, but the two procedures must be coordinated in implementation. |
| 8 | **ADR-0016 Extension Schema vs. Grants Table** | ADR-0016:324-325 | The `service_vault_grants` table would be a new extension table (Alembic migration). ADR-0016 requires registration in the extension schema registry. This is noted in §18.3 but the specific migration number and registry entry are implementation details for IMPL-044b. |

### 18.16 References

- AIRR owner ruling 2026-11-27 §3/§4 (source)
- GOV-002B-provisioning-model-proposal.md (attached to IMPL-044)
- GOV-002B-addendum-reseal-and-master-minimisation.md (attached to IMPL-044)
- ADR-0010 §5, §13, §17 (accepted)
- ADR-0017 (Active, Decision 4 conditionally approved)
- Q1(a), Q2-modified(a), D-a (explicit SERVICE_VAULT_KEY_SOURCE)
- `app/core/service_vault_keyring.py`, `app/core/service_vault_crypto.py`, `app/core/service_vault_key.py`
- `app/services/master_password_rotation.py:101-105`
- `app/core/defuse_compat.py:152,201`
- `tests/test_impl010_probe.py`, `tests/conftest.py` `isolated_service_vault_state`
- `docs/adr/0003-identity-authentication-mfa-and-cryptographic-unlocking.md`
- `docs/adr/0005-authorization-access-control-and-administrator-privilege-boundaries.md`
- `docs/adr/0007-effective-permissions-acl-precedence-and-conflict-resolution.md`
- `docs/adr/0008-encryption-architecture-master-password-and-cryptographic-key-lifecycle.md`
- `docs/adr/0009-session-architecture-api-token-lifecycle-and-server-side-vault-context.md`
- `docs/adr/0011-audit-logging-and-accountability.md`
- `docs/adr/0012-threat-model-and-trust-boundaries.md`
- `docs/adr/0016-database-schema-ownership-and-migration-governance.md`
- Task `t_9717d257` (owner approval gate)

---

*End of ADR-0010 §18 (Proposed Amendment — AIRR §4 Provisioning Model)*
