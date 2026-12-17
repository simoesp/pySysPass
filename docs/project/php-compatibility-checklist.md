# sysPass PHP Compatibility Checklist

This project aims to be fully compatible with the original sysPass PHP
application. That means matching not only features, but also schema behavior,
legacy data handling, encryption semantics, and operational expectations.

## Compatibility Standard

Compatibility should be treated as successful only when:

- A database created by sysPass PHP can be opened by `pySysPass` without manual data fixes.
- Passwords, master-password data, user profiles, shares, links, logs, and attachments created by PHP remain readable and semantically unchanged.
- Exports and imports preserve the same meaning as the PHP version.
- Python-only API or schema extensions do not require changes to a PHP-owned database.

## Current Guardrails In This Repo

- PHP schema mapping: `app/models/account.py`, `app/models/php_compatibility.py`
- PHP-compatible encryption helpers: `app/core/defuse_compat.py`
- Legacy runtime config loading: `app/core/syspass_runtime_config.py`
- PHP profile parsing: `app/services/user_profile_service.py`
- XML import/export support: `app/services/import_export_service.py`

## Remaining Parity Checklist

### 1. Database Schema Parity

- ✅ Table names, column names, and nullability are checked automatically against
  the upstream PHP schema snapshot by `tests/compatibility/test_schema_parity.py`;
  existing exceptions are explicit and no new drift can be introduced silently.
- ✅ Vendored schema files are checked against `../phpSysPass/schemas/` when the
  upstream checkout is available beside this repository.
- ✅ Scalar defaults are checked against the upstream schema with no exceptions.
- ✅ Every mapped column now emits the PHP-compatible MySQL type, display width,
  unsigned flag, binary width, and blob class while retaining SQLite-compatible
  generic types; the audited type-drift baseline is empty.
- ✅ Primary, unique, and ordinary index definitions and names match PHP; the
  audited index-drift baseline is empty.
- ✅ Foreign-key names, columns, targets, and update/delete actions match PHP;
  the audited FK-drift baseline is empty.
- ✅ The ORM-only `AccountHistory.accountId` and `PublicLink.itemId` foreign keys
  were replaced by explicit relationship joins without changing PHP metadata.
- ✅ `UserToUserGroup` retains ORM identity through mapper configuration without
  inventing a primary key absent from the PHP table.
- ✅ `AUTO_INCREMENT` behavior is checked against SQLAlchemy metadata.
- ✅ Alembic revision `001` delegates to the canonical PHP schema snapshot
  instead of maintaining a divergent hand-written table definition.
- ✅ Compatibility tests prevent the initial migration from reintroducing
  hand-written `op.create_table` definitions and verify full table coverage.
- ✅ Alembic downgrade drops tables in reverse dependency order and is tested
  against every foreign-key reference in the canonical schema.
- ✅ Every physical SQLAlchemy table emits `ENGINE=InnoDB`, `CHARSET=utf8`, and
  `COLLATE utf8_unicode_ci`, matching the canonical PHP schema; mapped views are
  explicitly excluded from physical table options.
- ✅ Bootstrap and Alembic use the canonical PHP definitions for
  `account_data_v` and `account_search_v`. Revision `002` repairs missing views
  in existing databases without replacing PHP-created views. A same-name
  physical table stops repair rather than being dropped. Revision `002` requires
  an online database connection so existing objects can be inspected.
- Remove or isolate Python-only behavior that implies extra persisted fields not present in PHP tables.
- ✅ No Python-only `AccountHistory` columns are mapped; the Python-only column
  exception map is empty (`action` is a computed, non-persisted property).
- ✅ `Account.clientId`/`categoryId` and the matching `AccountHistory` columns
  are `NOT NULL` in the ORM, as in PHP, and their nullability exceptions were
  removed. The API requires both IDs, as PHP `AccountForm::checkCommon()` does,
  and returns 422 for missing or unknown client/category/tag/user/group IDs
  and for values longer than the PHP columns. Deleting a client or category
  still used by an account or history row returns 409 (PHP's FKs restrict it;
  the ORM previously nulled the references). Verified on MySQL 8.0.46 by
  `tests/test_mysql_account_references.py`, which also runs in CI.
- ✅ `User.name`, `User.userProfileId`, and `User.hashSalt` are `NOT NULL` in
  the ORM, as in PHP, and their parity exceptions are gone. Only the `id`
  columns of `User`, `UserGroup`, and `UserProfile` remain listed; they are
  assigned explicitly, as in PHP.
- ✅ The entire backend suite also runs on MySQL 8, against a database
  bootstrapped from `schemas/dbstructure.sql` (`PYSYSPASS_SUITE_MYSQL_URL`, CI
  job "Backend tests on canonical MySQL 8"). Real foreign keys, `NOT NULL`
  columns, and strict lengths therefore apply to every test.

### 2. Encryption And Secret Handling

- Password reset and administrator password edits now use the existing PHP
  `isChangedPass` migration flow. Regression coverage begins with PHP-authored
  `mPass`/`mKey`, verifies they remain unchanged at password replacement, then
  verifies recovery with the previous login password. No schema changes are used.
- The online encryption-key rotation route still refuses requests. The vault
  master password is changed offline with `python -m app.rotate_master_password`,
  which follows PHP `MasterPassService::changeMasterPassword()` (accounts,
  matching history rows, encrypted custom fields, `masterPwd`, `lastupdatempass`).
  It is all-or-nothing in one transaction, backs up first, and verifies with the
  new password before commit. Upstream PHP decrypted a pySysPass-rotated vault
  and accepted the new hash. `ENCRYPTION_KEY` rotation is supported once no
  legacy values remain (`python -m app.encryption_key check`), then
  `end-sessions`.
- ✅ Sign-in follows PHP `loadUserMPass()`: a user's `mPass` older than
  `lastupdatempass` (MPASS_CHANGED) or one that fails `Hash::checkHashKey()`
  against `masterPwd` (MPASS_WRONG) no longer unlocks the vault. Previously,
  after a PHP master change, pySysPass would have kept using the old master and
  written ciphertext PHP users could not open.
- ✅ `masterPwd` hashing matches PHP `Hash::hashKey()`, including SHA-256
  pre-hashing of keys longer than 72 characters.
- ✅ The offline sysPass 3.2.11 fixture verifies PHP-created login/master bcrypt
  hashes, decrypts PHP-created `User.mPass`/`User.mKey`, and decrypts a password
  written by PHP's `account/saveCreate` endpoint from `Account.pass`/`Account.key`.
- ✅ Reverse round trip: every pySysPass credential write (account API
  create/update/copy, CSV/KeePass/XML import, public links) is decoded by the
  upstream sysPass PHP classes (`Crypt::decrypt`, `Vault::getData`,
  `PublicLinkKey`, `Util::unserialize`) at commit `9d0e169` with Defuse 2.4.0
  in `tests/compatibility/test_php_reverse_roundtrip.py`, a CI job. The PHP
  runtime is the class library, not the web UI; a UI-level check is still open.
- ✅ Writes without the vault master password are refused (`428`) instead of
  falling back to the Python AES format. Native-format rows are never passed to
  the legacy decryptor. Legacy Python rows stay readable and are not rewritten.
- ✅ Public links are created natively: a PHP-serialized `Vault` holding the
  `AccountExtData` that `getDataForLink()` would produce. Its serializer
  reproduces the PHP-authored fixture byte for byte. PHP links have no access
  password, so new links cannot have one; legacy password links stay readable.
- ✅ Built-in 2FA writes the PHP Authenticator plugin's own format: a
  `PluginData` row per enrolled user holding serialized `AuthenticatorData`,
  Defuse-encrypted under the vault master password (plugin commit `b304661`).
  The upstream plugin decodes pySysPass enrollments, and its TOTP check accepts
  them (CI). A PHP-authored row is a committed fixture; Python reproduces its
  bytes and signs in with its TOTP and recovery codes. Through the PHP web UI,
  with the plugin installed in the official 3.2.11 image, PHP's own 2FA step
  rejects a wrong code for a pySysPass enrollment and accepts a current TOTP
  and a pySysPass recovery code (CI). As in PHP, 2FA is checked
  after the vault is unlocked. Pending setup secrets stay outside PHP tables
  (`data/two-factor-pending.json`), so a row always means "enrolled". New
  secrets and recovery codes use PHP's formats.
- ✅ `python -m app.encryption_key migrate` converts legacy pySysPass account,
  history, and 2FA rows to the native formats; upstream PHP reads the converted
  rows (CI). Legacy public links are reported and removed only on request,
  never converted. The enabled/enforced
  policy now lives in runtime JSON. Saving the 2FA mode clears the old JSON in
  `Plugin.data` and sets PHP's `versionLevel`; until then PHP's plugin upgrade
  could fail on that row. PHP's per-plugin expiry warnings are not shown.
- Confirm temporary master password and password-reset flows do not diverge from PHP semantics where shared data is involved.

### 3. Auth, Permissions, And Profiles

- ✅ The real 815-byte PHP-serialized profile fixture parses all 30 permission
  flags without requiring a PHP runtime.
- ✅ JWTs and server dependencies preserve PHP's distinct `isAdminApp` and
  `isAdminAcc` scopes; account administrators no longer inherit application
  configuration privileges from a composite admin flag.
- ✅ Account and sharing routes enforce PHP's separate view, create, edit,
  password, delete, private-account, and permission-management capabilities.
- ✅ A live PHP-authored ACL corpus (100 bulk accounts, 10 non-admin users,
  five teams, and four profiles) was exercised through both PHP's web search
  and the pySysPass ACL. The comparison exposed and fixed a secondary-group
  share leak: `AccountToUserGroup` shares now apply to the primary group unless
  PHP's `accountFullGroupAccess` option is enabled, while secondary main-group
  visibility remains intact. All ten users now match PHP's recorded account
  IDs, with no missing or extra rows.
- ✅ The minimized offline ACL fixture records the PHP-visible IDs and only the
  ACL-relevant rows for all 100 accounts and ten users. CI reconstructs the
  corpus without MySQL or secret payloads and checks both the secure default
  and PHP's optional full-group-access behavior.
- ✅ Sessions follow PHP's inactivity timeout (`session_timeout`, default 300
  seconds, from runtime JSON or the `Config` table; PHP's `config.xml`
  `sessionTimeout` is not read) and end on logout.
  Tokens bind to an HMAC of `User.pass`, so a password changed by sysPass PHP
  also ends pySysPass sessions. Revocation state lives in `data/sessions.json`,
  not in PHP tables.
- ✅ Item presets use PHP's format: types `account.permission`,
  `account.private`, `account.password`, and `session.timeout`;
  PHP-serialized `SP\DataModel\ItemPreset\*` data; and PHP's
  `sha1(type . ids . priority)` hash. A PHP-authored fixture round-trips byte
  for byte, and PHP's `ItemPresetData::hydrate()` reads pySysPass rows (CI).
  Lookup follows PHP's `getByFilter()` score. Fixed presets are enforced as in
  PHP: session lifetime per client network, account privacy, default shares,
  and password policy. Earlier pySysPass rows (JSON, other type names) are shown
  as legacy and not applied until resaved. `use_image` is enforced as in PHP
  `getPasswordPreset()` (fixed presets only): viewing a password returns an
  image. `score` is stored only; sysPass PHP 3.2.11 does not enforce it either
  (it feeds the edit form, and `PasswordValidator` never reads it).
- ✅ Password-as-image settings: `account_pass_to_image` (falling back to PHP
  `config.xml` `accountPassToImage`) and `publinks_image_enabled` (falling back
  to `publinksImageEnabled`) follow PHP `viewPass` / `viewLink`. Copy still
  returns text, as in PHP. The PNG is rendered with Pillow's bundled font, not
  PHP's NotoSans, so it is not pixel-identical; no data is persisted.
- Confirm user-group membership behavior matches PHP tables exactly.
- ✅ Maintenance mode is enforced: sign-in, API (including API tokens), public
  links, password reset, and registration return 503. Deliberate divergence:
  PHP admits only the maintenance task's lock holder, while pySysPass admits
  application administrators so maintenance can be switched off in the UI.
- ✅ Force HTTPS redirects plain HTTP (308), like PHP `HttpUtil::checkHttps()`,
  after trusted-proxy scheme normalization.
- ✅ Attachments follow PHP: `files_enabled` gates upload and listing, the
  decoded size is compared with `files_allowed_size` × 1000 bytes (maximum
  16384 KB), and the stored extension is the upper-cased file-name suffix.
  The MIME rule follows PHP `checkAllowedMimeType()`: the declared type is
  accepted if allowed, otherwise the type libmagic detects from the content
  (PHP `mime_content_type()`), which is then stored instead. The allowed list
  is pySysPass's `files_allowed_mime`, otherwise PHP `config.xml`
  `filesAllowedMime`, where an empty PHP list refuses every upload. The image
  installs `libmagic1`; without libmagic only the declared type is checked.
  Detection results can differ from PHP's where the magic databases differ
  (PHP's fileinfo bundles its own). Divergence: with no list configured in
  either place, pySysPass applies no MIME rule (only `files_allowed_exts`),
  whereas PHP's default empty list refuses every upload.
- Compare admin, account-admin, disabled-user, and forced-password-change behavior with upstream sysPass flows.

### 4. Account And Sharing Behavior

- ✅ Main account-group members receive edit access as PHP's
  `AccountAclService` specifies. Explicit group shares retain their own
  `isEdit` decision and apply to secondary memberships only when
  `accountFullGroupAccess` is enabled; legacy `otherUser*` metadata does not
  override those decisions.
- ✅ A PHP-authored custom-field corpus covers 100 accounts with eight field
  types and 800 values. Custom-field value routes now inherit the parent
  account's profile and object ACL instead of exposing arbitrary item IDs to
  any authenticated user; category, client, user, and group values require the
  corresponding management capability.
- Validate account CRUD, history, favorites, tags, files, public links, and sharing against PHP-created records.
- ✅ Files now require `acc_files` (or the PHP account/application admin
  scope) plus the account ACL; writes require edit access. Public-link creation
  accepts `acc_public_links` or `mgm_public_links`; management requires
  `mgm_public_links`, matching PHP's action gates. Nested resources must belong
  to the account named in the URL.
- ✅ JWT-authenticated routes reload the user on every request, reject disabled
  or deleted PHP users, and use current `isAdminApp`/`isAdminAcc` values instead
  of stale token roles.
- Match PHP account-admin global account visibility while retaining its private
  and private-group filters.
- Verify PHP application-layer behavior when deleting an account with a public
  link. `PublicLink.itemId` intentionally has no FK cascade, so Python must not
  leave an orphaned encrypted link servable unless PHP does the same.
- Extend the PHP-authored ACL fixture with mutation checks for creating,
  changing, and revoking user and group shares in both applications.
- Confirm counters and audit side effects match PHP expectations where the same tables are reused.

### 5. Import/Export Parity

- ✅ A real password-protected sysPass PHP 3.2.11 export was parsed by
  pySysPass. All 107 accounts and their ID-based category, client, and tag
  references were recovered, and an account password encrypted by PHP was
  decrypted successfully after the outer export layer was removed.
- ✅ Clean-database restores create PHP-compatible SHA-1 `hash` values for new
  categories, clients, and tags; the regression test removes every exported
  lookup row before import so this required creation path cannot be bypassed.
- ✅ Python now emits the native `Root`/`Meta`/section layout, preserves native
  account `pass`/`key` ciphertext, and uses PHP-compatible Defuse encryption for
  protected exports. PHP's own DOM/Defuse runtime verified a Python export's
  SHA-1/HMAC integrity fields and decrypted all four sections.
- ✅ Application-level round trip through the PHP web UI (CI job "sysPass PHP
  web UI reads pySysPass data"): the official sysPass 3.2.11 image is
  installed by its own installer, and pySysPass joins the PHP-created database
  with the same salt. pySysPass signs in as the PHP-created admin, unlocking a
  PHP-authored vault, then writes an account and a public link. PHP's
  `viewLink` page and `account/viewPass` dialog show the password, and PHP
  updates the counters.
- ✅ A password-protected XML export written by pySysPass imports through the
  PHP web UI's own Import screen (export and master passwords). After the
  source account is deleted in pySysPass, PHP's view-password dialog decrypts
  the imported copy (same CI job).
- ✅ CSV, XML, and KeePass imports follow upstream PHP (`CsvImportBase`,
  `KeepassImport`, master `9d0e169`): CSV/XML rows without a client or category
  are rejected and reported, and KeePass entries get the `KeePass` client and a
  category named after their parent group, including root-group entries
  (previously uncategorized). A failing row is rolled back to a savepoint so
  later rows still import. Python's header-based CSV and per-entry `client`
  KeePass field remain Python conveniences, not PHP formats.
- Add PHP-authored KeePass and CSV fixtures before claiming byte-level format
  parity; the external KeePass fixture test still skips without `../phpSysPass`.

### 6. Runtime Configuration Compatibility

- Verify JSON runtime config, legacy `config.xml`, and cache fallbacks resolve values the same way PHP expects.
- Add tests for mixed environments where both modern JSON config and legacy PHP config artifacts exist.

### 7. Operational Compatibility

- ✅ A disposable virgin MySQL 8 instance was validated through canonical
  bootstrap (including idempotence), Alembic upgrade/downgrade, and direct
  SQLAlchemy metadata creation; all 27 physical tables used InnoDB and the PHP
  `utf8`/`utf8_unicode_ci` settings (reported by MySQL 8 as `utf8mb3_unicode_ci`).
- ✅ A live sysPass PHP 3.2.11 initialization was opened read-only through the
  pySysPass ORM. Its 27 physical tables matched the canonical schema
  semantically, PHP created both expected views, and the ORM loaded the native
  admin row, `$2y$` password hash, Defuse `mPass`/`mKey` payloads, and runtime
  configuration without data fixes.
- Add upgrade-path tests for partially initialized or migrated databases.
- Confirm reverse-proxy, LDAP, notifications, and backup flows do not require Python-only database changes.
- ✅ Per-account audit trail writes to and reads from the existing
  `EventLog` table only. Since upstream EventLog has no `accountId`
  column, the account is referenced in the description via an
  `[acc:<id>]` marker (PHP also references accounts in EventLog
  descriptions), so no Python-only schema is introduced.
- ✅ Account-history visibility follows PHP `getFilterHistory`: each
  snapshot is filtered by its own `userId`/`userGroupId`/privacy columns
  (explicit shares matched by accountId), in addition to the route-level
  account ACL. Snapshot-era visibility now matches PHP after an account
  changes main group.
- ✅ Account ACL parity hardened: user creation requires an explicit
  primary group (no implicit group-1/Admins fallback, also enforced for
  LDAP provisioning via `ldap_defaultgroup`), the `acc_global_search`
  profile permission is honored with the `global_search` config, and
  explicit user shares short-circuit group-derived edit rights in PHP
  `compileAccountAccess` order.
- ✅ Two-factor authentication uses only upstream schema: per-user state
  lives in `PluginData` (`name='Authenticator'`, secrets encrypted at
  rest) and the global tri-state policy (disabled/enabled/enforced) on the
  Authenticator `Plugin` row — the same locations the PHP Authenticator
  plugin uses; the PHP `User` table gains no columns.
- ✅ LDAP login follows PHP AuthProvider semantics: LDAP is tried before
  database auth when enabled, successful logins provision/sync the local
  user (`isLdap`, default group/profile, password hash for fallback), the
  user lookup covers posix and Active Directory attributes, and no
  Python-only schema changes were needed (validated against a live AD).

### 8. Compatibility CI

- ✅ The `Backend tests (pytest)` job runs unit tests together with schema,
  PHP-authored encryption/profile, ACL, and import/export regressions.
- ✅ A separate MySQL 8 bootstrap job asserts all 27 physical tables and both
  canonical account views, checks that the views are queryable, and verifies
  bootstrap idempotence.
- ✅ The MySQL job also runs API and import tests on a disposable database
  bootstrapped from the canonical schema (`tests/test_mysql_account_references.py`).
- The upstream-checkout freshness and external KeePass fixture checks skip
  when their external files are unavailable. Supply pinned fixtures before
  claiming that those checks run in every CI build.

## Immediate Priorities

1. Keep the database/API surface aligned with PHP-owned schema.
2. Add PHP-authored sharing fixtures and export samples to the test suite.
3. Build a parity matrix covering schema, encryption, permissions, and import/export.
4. **Document PHP fixture skips and enable `PYSYSPASS_PHP_VERIFY_CMD` for full parity verification.**
\\nBoth tests are gated by `PYSYSPASS_PHP_VERIFY_CMD` environment variable pointing
at the PHP verification script. Adding this to CI would provide complete upstream
parity verification, but the external PHP runtime is not available in the current
CI environment.

## Public-link limits and remaining format gap

Public-link access now atomically enforces PHP's strict `countViews <
maxCountViews` and `time < dateExpire` checks and increments both view counters.
New links use the existing `publinks_max_views` runtime setting. Zero is an
exhausted limit in PHP; previously Python-created zero-limit links must be
recreated with a positive configured limit. No stored links are rewritten.

Native PHP public-link Vault reads are now supported with a PHP-authored
synthetic fixture, strict data-only deserialization, and Defuse authentication.
The reader returns the frozen snapshot (including its password) and respects
PHP view limits and counters. Legacy Python links retain their previous
password checks. See [the reader notes](php-public-link-reader.md) for format,
fixture provenance, and snapshot/deletion behavior.

Full public-link format parity remains incomplete: Python creation still
writes the legacy format, and native writes plus live PHP UI round trips
remain open. No encrypted payloads are migrated.


Backup recovery follow-up: a MySQL 8 rehearsal restores the canonical schema and
a Category row using container dump/import clients without adding schema fields.
Mounted runtime files restore offline. This is recovery coverage, not proof of
full PHP runtime or encrypted payload parity; external fixture skips remain.

Runtime JSON writes now serialize and replace atomically without changing key
names, grouped values, or XML/cache fallback precedence. Regression tests preserve
the existing PHP password salt and unrecognized document sections during updates.
