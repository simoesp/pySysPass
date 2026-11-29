# Backup Signature Policy and the Legacy Unsigned-Archive Procedure (C4-SIG)

**Status:** implementation record for owner decision 2026-11-28 §6
**Code:** `app/core/backup_crypto.py`, `app/services/backup_service.py`, `app/restore_legacy_backup.py`
**Tests:** `tests/test_backup_signature_downgrade.py` (23 tests); the pre-existing pin
`test_backup_legacy_unsigned_restores_when_not_required` in `tests/test_backup_encryption.py`
was reworked for the new policy (see Compatibility impact).

---

## The policy

A **configured verification keyring** — the `verification_keyring` argument of
`verify_archive_before_extract` or the `BACKUP_VERIFICATION_KEYRING`
environment variable — **implies that the Ed25519 manifest signature is
required**. With a keyring configured, every restore fails closed when:

| Condition | Outcome |
|---|---|
| `signature` stripped from the manifest | reject (`Backup manifest missing signature`) |
| `signing_key_id` stripped | reject (unknown/missing key) |
| both stripped | reject (missing signature) |
| `signature` tampered or made by a foreign key | reject (`Backup signature verification failed`) |
| `signing_key_id` not in the verification keyring | reject (`signing key ... not found`) |
| valid signature, known key | restore |

**There is no fallback to unsigned restoration after any signature failure.**
Before this change (PR #88, cc5d5b8) the both-stripped case restored
unsigned: the HMAC covers only the concatenated ciphertexts, so it cannot
detect a manifest whose signature fields were surgically removed. The
signature is the only authenticity check over the manifest itself — which is
what binds key_id, nonces, tags, the HMAC and the member set to a trusted
publisher.

`BACKUP_REQUIRE_SIGNATURE` remains a separate, explicit opt-in that fails
closed even when it must report "no verification keyring provided"; the two
switches compose exactly as before for signed archives.

## Compatibility impact

This **tightens** verification and changes externally visible behavior in
three ways:

1. **Deployments that set `BACKUP_VERIFICATION_KEYRING`** now reject archives
   that PR #88 and earlier silently accepted: genuinely unsigned archives
   (created before manifest signing existed) and stripped/tampered manifests.
   This is the intended security fix — the downgrade path was the defect —
   but it means an operator with the keyring configured and pre-signing
   archives on disk will hit a hard restore failure until they use the
   procedure below.
2. **Deployments without a verification keyring** are unaffected: no keyring,
   no signature requirement (same as PR #88), unless
   `BACKUP_REQUIRE_SIGNATURE` is set.
3. **The pre-existing test**
   `tests/test_backup_encryption.py::test_backup_legacy_unsigned_restores_when_not_required`
   asserted the overruled behavior by name ("...restores when not
   required"). It was introduced by the 2026-11-27 GOV-003 snapshot, before
   the owner §6 decision, and is reworked — not weakened — to pin the new
   policy: normal restore now fails closed for the unsigned archive, and the
   sanctioned legacy allowance restores it (same keyring, same integrity
   expectations). The remaining 97 backup tests are untouched and green.

No schema, API or PHP-compatibility surface changed: the manifest fields,
`syspass.xml` export/import and the encrypted member format are unchanged.
The change is confined to restore-side policy plus an additive operator
procedure.

## The legacy unsigned-archive procedure

The ONLY sanctioned way to restore an unsigned archive when the deployment
has a verification keyring configured. Normal restore never consults it;
there is deliberately **no global switch** that re-enables unsigned
restores.

### Guarantees

- **Per-archive, digest-pinned.** The allowance applies only while the
  archive's sha256 (computed over the raw file) equals the digest the
  operator pinned. Any edit after pinning — including a re-strip of the
  manifest — voids it.
- **Integrity stays enforced.** AES-256-GCM authentication of every member
  (wrong-key detection) and the HMAC over the ciphertexts run in full; only
  the missing *signature* is tolerated, and only for the pinned archive.
  Signed archives with anomalies (foreign/tampered signature) that lack a
  `signature` but carry `signing_key_id` are refused.
- **Audited.** Each consumed allowance writes a WARNING log record and a
  JSONL record to `BACKUP_LEGACY_AUDIT_LOG` (when configured), including
  archive name, sha256, encryption key_id and the allowance timestamp. The
  restore result also carries `legacy_unsigned_allowance` with the same
  receipt.
- **Cannot weaken normal verification.** It is a separate entry point
  (`verify_archive_with_legacy_allowance`, surfaced only as the
  `legacy_allowance_sha256` keyword of `restore_backup`, or the CLI flag
  below); the normal restore code path never passes it.

### Operator procedure

Restore a legacy archive while all application writers are stopped:

```bash
# 1. identify the archive and pin its digest
sha256sum backups/syspass_full_backup_XXXX.zip

# 2. restore via the dedicated command (re-signs a copy in the same step)
python -m app.restore_legacy_backup \
    syspass_full_backup_XXXX.zip \
    --sha256 <digest from step 1> \
    --re-sign --confirm-stopped
```

- Without `--re-sign` the command restores only.
- With `--re-sign` the archive is restored AND a signed copy is published
  as `<filename>.signed.zip`; the new sha256 and signing key id are in the
  JSON output. Record the mapping (legacy digest → signed digest) in the
  change log. The signed copy restores through the normal path from then on;
  the original is left byte-for-byte intact so the pinned digest remains
  checkable.
- The programmatic API is equivalent:
  `BackupService.restore_backup(filename, offline=True, legacy_allowance_sha256=digest)`
  and `BackupService.resign_legacy_backup(filename, new_filename)`.

### Recommended remediation window

The allowance is a migration path, not a steady state. For each legacy
archive an operator restores, re-sign it immediately; once all retained
archives are signed, stop using the procedure (and consider retiring the
`sha256sum` bookkeeping). The audit JSONL gives the reviewer an exact list
of which archives entered the vault through the compatibility door.

### Failure modes

| Situation | Outcome |
|---|---|
| Digest does not match the archive | reject before any verification |
| Digest malformed (not 64 hex) | reject |
| Archive is actually signed | reject (procedure is for unsigned archives) |
| Archive unencrypted or pre-manifest | reject (manifest+encrypted required) |
| Payload tampered after pinning | digest mismatch, reject |
| Payload tampered before pinning | HMAC/GCM failure, reject |
| Verification keyring misconfigured (missing/unreadable) | reject (keyring still mandatory) |
| Audit file not writable | allowance proceeds; failure logged as WARNING |
