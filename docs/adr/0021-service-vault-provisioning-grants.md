# ADR-0021 — Service Vault Provisioning Grants (GOV-002B)

## Status

**Status:** Accepted

## Context

ADR-0010 established the service vault context model where creating a service account seals the global master password into the service vault context under the service vault key. Once that context expires or is revoked, nothing durable lets the server rebuild it. The master password is never stored in recoverable form (ADR-0010 §3 "no persistent plaintext"). So "re-establish the context" (§5, §13) has no source of master material unless one is defined.

GOV-002B (2026-11-28) proposed a provisioning grant model to close this gap. The owner approved all 8 decisions on 2026-12-07.

## Decision

### 1. Provisioning Authority

Every provisioning grant is created by a human administrator in an MFA-verified, vault-unlocked session. No service token, service account, cron job or agent can create, extend or widen a grant.

**Authorization boundary:** `POST /api/v1/service-accounts/{id}/grants` requires the `admin` role, a fresh MFA assertion, and a vault-unlocked human session. Service-token principals get 403 before any processing.

**Two-person rule:** For `export` and `admin` scopes, one admin proposes a grant and a second admin approves within a TTL.

### 2. Master-Material Acquisition

The server learns the master password only from the granting authority's live unlocked session. It is never typed into a service request, read from configuration, or recovered from logs.

The grant endpoint takes master material from the server-side session vault context of the authenticated admin. It is never part of the request body.

### 3. Persisted Cryptographic Authorization

A grant is authorization and key material in one authenticated record. Tampering with any bound field (service, scopes, expiry, versions) makes the envelope unopenable.

**Storage:** A `service_vault_grants` table with an Alembic migration registered as a pySysPass-only extension table (ADR-0016 registry).

**Grant envelope:** The master password sealed with AES-256-GCM under the per-service DEK. The DEK is wrapped by the root key. The AAD binds service id, grant id, master version and root-key version.

### 4. Context Derivation from Grants

A service vault context exists only if it is derived from a currently valid grant, by a currently valid token with the required scope, for a currently enabled identity. It never outlives its grant.

**M3 hybrid (DECISION 8):** Read and export scopes get scoped per-account key grants (no master); master-bearing grants only for scopes that create accounts, under the two-person rule.

### 5. Renewal Authorization

Renewing a context never extends its grant. Renewing a grant is a provisioning act, governed by §1.

**No automatic renewal (DECISION 2):** Grant renewal always needs a human authority, with notifications before expiry.

### 6. Absolute Provisioning Expiration

Every grant has a hard `not_after`. Nothing can make a grant valid past it.

**Lifetime (DECISION 3):** Default 30 days, maximum 90 days, configurable lower.

### 7. Service-Identity Disabling

Disabling an identity blocks all of its tokens, contexts and grant derivations immediately.

**Compromise semantics (DECISION 4):** A compromise-flagged disable revokes the identity's grants; an administrative pause does not.

### 8. Master-Password Rotation (Re-seal)

**Re-seal on rotation (DECISION 5a):** In the same transaction as the master swap, the rotating admin's session re-seals every active grant under the new master version (one new envelope per grant, carried forward with the same expiry and scopes), and all contexts are invalidated.

**Guarantees (addendum R1-R6):**
- R1: Transactional integrity — all in one database transaction
- R2: Only active grants are carried forward
- R3: Interrupted rotation leaves old state intact
- R4: Authorization preserved, never widened
- R5: No secret material in logs or audit
- R6: Evidence via crash injection tests

### 9. Restart Recovery

**Invalidate at start (DECISION 6):** All service vault contexts are invalidated at process start. Services re-derive from their grants with their tokens, while grants survive restarts.

### 10. Containment Table (DECISION 7)

| Compromise | Containment |
|---|---|
| Service token leaked | Revoke the token. The grant survives; issue a new token. |
| Service host compromised | Disable the identity with compromise semantics, which revokes its grants. Rotate the master password. |
| DEK compromised | Rotate that service's DEK and re-seal its grant. |
| Root key compromised | Emergency root rotation and a master-password rotation. Treat every grant as exposed and revoke all of them. |
| Admin session compromised | Revoke every grant created by that admin since the suspected time, and rotate the master. |

## Consequences

### Operational

- Service accounts require an explicit provisioning grant before they can derive contexts
- Grants have a bounded lifetime (30-90 days) and must be renewed by a human
- Master-password rotation re-seals all active grants in the same transaction
- Contexts are invalidated at process start

### Development

- New `service_vault_grants` table via Alembic migration
- Grant endpoints: POST/GET /grants, POST /grants/{id}/approve|renew|revoke
- Context derivation from grants (M3 hybrid)
- Re-seal integration in master-password rotation

### Security

- No global master password exposure for read-only services (M3)
- Two-person rule for export and admin scopes
- Grants are versioned and tamper-evident
- Fail-closed on any re-seal failure

## References

- GOV-002B proposal (attachment 18 on IMPL-044)
- GOV-002B addendum (attachment 23 on IMPL-044)
- ADR-0010: Service Accounts, Workload Identity and Automated Credential Retrieval
- ADR-0016: Database Schema Ownership and Migration Governance
- ADR-0017: Configuration and Secret Management