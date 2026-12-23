# CodeQL py/weak-sensitive-data-hashing false positives

## Root cause

GitHub's default code-scanning setup runs CodeQL's `py/weak-sensitive-data-hashing`
query on this repository. PR #121 (and the PR #110 work it builds on) introduced 7
findings of that rule, all of which are legitimate SHA-256 uses mandated by sysPass
PHP interop, not weak password hashing:

* `app/core/defuse_compat.py:96,116,165,187,220` — Defuse v2 wire-format prehash
  (`sha256` is mandated by PHP's `KeyOrPassword::deriveKeys()`); the actual
  password hardening is PBKDF2, which follows immediately.
* `app/services/auth_service.py:69` — PHP `Hash::getKey()` compatibility: keys
  longer than 72 bytes are SHA-256 hashed before bcrypt truncates them to 72 bytes,
  mirroring PHP's silent truncation.
* `app/core/service_vault_key.py:234` — service-vault login fingerprint, HMAC-SHA256
  key fingerprint with the same prehash pattern as `defuse_compat.py`.

Each site carries an in-source `codeql[py/weak-sensitive-data-hashing]` suppression
comment, and the complete rationale is recorded in `config/codeql-allowlist.json`.

## Why these are not security issues

SHA-256 here is never used to store or verify a password on its own. It is a
prehash/input-transformation step inside a PBKDF2-based key derivation (Defuse
v2) or a PHP-bcrypt compatibility shim. Replacing it would break decryption of
sysPass-created vaults and is explicitly out of scope (ADR-0008, ADR-0012:
preserve sysPass PHP cryptographic interop).

## Why there is no custom CodeQL workflow

A `github/codeql-action` workflow that post-processes and re-uploads a SARIF
was considered (closed PR #120), but GitHub rejects it:

> Code Scanning could not process the submitted SARIF file:
> CodeQL analyses from advanced configurations cannot be processed when the
> default setup is enabled.

The repository runs GitHub's default code-scanning setup, which cannot be
reconfigured per-query without changing repository settings (out of scope for
this fix). CodeQL is also not a branch-protection gate (ADR-0019), so these
findings do not block merging.

## Suppression

The 7 findings are reviewed false positives. They are dismissed through GitHub's
code-scanning alert suppression (dismissed as "false positive"), referencing this
document and `config/codeql-allowlist.json`. This dismissal is a repository
code-scanning settings action and is not achievable by a CI push: the
default-code-scanning vs advanced-config-SARIF-upload conflict means a filtered
SARIF cannot be uploaded to clear these alerts from CI.
