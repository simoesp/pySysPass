# IMPL-017 — Database-backed session storage

## Objective and authority

Replace the transitional file-based `data/sessions.json` revocation store with an
authoritative MySQL/MariaDB `sessions` table, eliminating multi-worker state
divergence (`T-DEP-03`).

Governing decisions: ADR-0009 §5 (database session backend, fail-closed),
ADR-0015 §3.3 (database required before multi-worker/HA can be claimed),
ADR-0016 §9/§12 (Python extension table, additive migration, one-time data
migration). No PHP-owned table is created, altered or dropped.

## Design

`app/models/session.py` / Alembic revision `006_database_sessions` define one
extension table. Each row is a revocation record identified by a `scope`
discriminator:

| Scope | `session_id` | Meaning |
|-------|--------------|---------|
| `token` | JWT `jti` | Logout/refresh revocation; `authenticated_until` is the token expiry |
| `user` | `user:<id>` | All tokens of one user issued before `not_before` are rejected |
| `global` | `*` | All sessions issued before `not_before` are rejected |
| `meta` | `__legacy_sessions_json_imported__` | Migration marker; never used for auth |

ADR-0009 §5's `vault_until`, `revoked_until`, `ip_address` and `user_agent`
columns are created as a nullable superset; the server-side vault context work
may populate them later without another migration.

`SessionStore` keeps its public API (`revoke_token`, `revoke_user`, `revoke_all`,
`is_revoked`) so no caller in `deps.py`, `auth.py`, the CLI scripts or the
rotation service changed. It opens a short-lived SQLAlchemy session per
operation against a configurable factory. If the backend raises, the store
raises `SessionStoreUnavailableError` — requests fail closed instead of falling
back to stateless JWT validation (ADR-0009 §11).

`path` remains on the store because `app/core/service_vault_key.py` uses its
parent as the deployment data directory.

## Migration path

On the first store operation, if `data/sessions.json` exists and no marker row
is present, live revoked JTIs and non-stale `not_before` stamps are inserted
into the table and the file is renamed to `sessions.json.migrated` (archived,
never deleted). A duplicate-key race between workers is resolved by the
marker's unique constraint. Expired rows are pruned on writes.

Rollback is additive: `alembic downgrade 005_service_accounts` drops only the
extension table; PHP ignores it.

## Verification evidence

Executed in the isolated worktree `/srv/pySysPass/.worktrees/IMPL-017` with the
project virtualenv (Python 3.12, pytest 9.1.1):

- `pytest tests/test_impl017_db_sessions.py -q` → **9 passed** (model shape,
  migration chain + rendered MySQL DDL, cross-store visibility, user/global
  revocation, fail-closed, legacy import/archival, no file recreation).
- `pytest tests/test_sessions.py -q` → **14 passed** (unchanged session API
  and auth-flow behaviour).
- `pytest tests/test_sessions.py tests/test_impl017_db_sessions.py
  tests/test_security_regression_adr0012.py::TestDoSThreats::test_T_IDS_03_session_storage_dos_session_limits -q`
  → **23 passed**.
- Migration DDL rendered with Alembic's MySQL dialect produces
  `CREATE TABLE sessions`, the unique key, the `User.id` foreign key and
  `utf8mb4_unicode_ci`.
- `ruff check` on all newly written/rewritten files → **All checks passed**.
- Regression control: a pristine baseline worktree was run with the same 26
  failing node IDs from the first full-suite run — 25 failed there too. The
  single difference was the DoS test that read the removed file internal; it
  was ported to the authoritative table and now passes. The remaining 25
  failures belong to the in-flight emergency-auth, backup, service-vault and
  master-rotation cards.

## Integration notes / limitations

- The branch is based on commit `0a87c6b`. Uncommitted baseline work from
  other cards (migrations 003–005, extension models, ADR docs) was copied into
  the worktree for verification but deliberately **not** committed here.
- The baseline Alembic chain is broken independently of this card: revision
  `004_audit_logging.py` declares `revision = "004"` while `005_service_accounts.py`
  declares `down_revision = "004_audit_logging"`. `alembic upgrade head` cannot
  resolve until that is corrected by its owning card. Migration 006 chains
  correctly from `005_service_accounts`.
- `docs/adr/REGISTER.md` and `docs/GLOSSARY.md` are untracked files owned by
  the ADR/documentation cards; their IMPL-017 status/term updates belong at
  integration. Committed docs (`docs/api/reference.md`,
  `docs/project/php-compatibility-checklist.md`) were updated here.
- Alembic migrations are still a manual operator action (ADR-0016); this card
  does not add startup migration execution or advisory locking (IMPL-015/016).
- `graphify update .` ran successfully in the worktree (4,831 nodes,
  12,975 edges). Generated graph files are build output and are left for the
  integration card to commit with the rest of graphify-out.
