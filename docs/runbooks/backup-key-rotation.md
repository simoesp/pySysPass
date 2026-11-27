# Backup Encryption Key Rotation Runbook

**ADR reference:** ADR-0013 §8 (Backup Key Rotation), §9 (Independent Recovery
Storage), §1 (Key Rotation requirements).
**Applies to:** the AES-256-GCM backup encryption keyring introduced by
IMPL-007 (`app/backup_key.py`, `app/core/backup_crypto.py`).

This runbook documents the *routine* rotation procedure: replacing the current
backup encryption key with a new one while guaranteeing that every backup
encrypted under an older key version remains restorable. Restoring such a
historical backup needs only the standard restore procedure below plus the
retained key version ([backup-recovery.md — Restore
procedure](../backup-recovery.md#restore-procedure)); changing the vault
master password is a different operation
([backup-recovery.md — Changing the vault master password](../backup-recovery.md#changing-the-vault-master-password))
and does not rotate backup keys.

## Policy (ADR-0013 §8)

- Every key in the keyring has an explicit **key id** (version). The keyring
  records which version is `current`; the id is written into each backup's
  `manifest.json` at publish time.
- **Historical keys are retained.** Rotation adds a new current version; it
  never removes old ones. Backups decrypt with the version recorded in their
  manifest (`key_for_id`), so old backups stay recoverable as long as their
  key version is still in the keyring.
- **A version is never deleted while a backup encrypted under it exists.**
  Retirement is a documented manual decision, not an automatic eviction.
- **A missing key is never silently replaced.** If an archive's key id is not
  in the keyring, restore fails with `BackupKeyMissing` — it does not fall
  back to the current key.
- **Compromise is handled by rotation + re-encryption**, and the compromised
  key is preserved until every archive it protects has been re-published
  under the new key (see below).

## Mechanics you are operating on

Keyring file (`$BACKUP_KEYRING_PATH`, else `/etc/syspass/backup-keyring.json`,
else `config/backup-keyring.json`), mode `0400`, owned by the service account:

```json
{"current": "v2", "keys": {"v1": "<64 hex>", "v2": "<64 hex>"}}
```

Each backup archive carries a plaintext `manifest.json` recording the `key_id`
that sealed its payload members. CLI (`python -m app.backup_key`, run from the
project directory / container with the same environment as the service):

| Command | Effect | Exit status |
|---|---|---|
| `status` | Print keyring path, `current`, retained `versions` | `0` usable, or exception active; `1` unusable without exception |
| `init [--key-id v1]` | Generate the first key | `1` if a current key already exists — rotation must be explicit |
| `rotate --key-id <id>` | Add `<id>` as a new current key; retain all older versions | `1` on invalid/duplicate id or missing keyring |

`rotate` refuses an id that already exists (`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`
ids only), so version history cannot be silently overwritten.

## Rotation procedure

Frequency: schedule it with your key-management policy (at minimum on every
suspected exposure of the keyring or its backups, on personnel changes with
keyring access, and at each end of the archive retention horizon described in
"Retiring a key version" below).

### 1. Prerequisites

1. Identify the keyring in use and back it up **before** touching it:

   ```bash
   python -m app.backup_key status
   ```

   Confirm `"usable": true` and note the `keyring` path and `versions`. If the
   keyring path is set through `BACKUP_KEYRING_PATH`, use the same environment
   you use for the service and the restore CLI.

2. Copy the current keyring file to your independent recovery storage (see
   "Independent recovery copy" below). This is the safety net for every step
   that follows: rotation rewrites the file atomically, and a bad copy made
   here is the only thing an operator can restore from.

3. Take a fresh backup **under the current key** so you have a known-good
   archive whose key id you can predict:

   ```bash
   curl -fsS -X POST "$API/api/v1/backup/create" -H "Authorization: Bearer $TOKEN"
   ```

   (Or use the UI's backup action.) The response's `encryption` object must
   report `"encrypted": true` and the current `key_id`; if `encrypted` is
   `false`, `BACKUP_ALLOW_UNENCRYPTED` is active — that is the admin
   exception, not a rotation problem, but it must be closed after rotation.

### 2. Rotate

Pick a version id that is not already in the keyring (e.g. `v2` after `v1`, or
a date-based id such as `2026-11-27`):

```bash
python -m app.backup_key rotate --key-id v2
```

Expected output: `{"rotated": true, ..., "key_id": "v2", "retained": ["v1"]}`.
The retained list must show every previous version; if a version that protects
live archives is missing from it, stop and restore the keyring from the step 1
copy.

No service restart is required: the keyring is re-read on each backup
operation. There is a short window in which an in-flight backup may seal under
the old id — harmless, because both ids remain valid and manifests record
which one was used.

### 3. Verify

1. New backups use the new key. Publish one backup and check its manifest key
   id matches the new version:

   ```bash
   python -m app.backup_key status        # "current" is the new id
   unzip -p BACKUP.zip manifest.json | grep key_id
   ```

   (`manifest.json` is stored in plaintext for exactly this audit; the create
   response's `encryption.key_id` reports the same value.)

2. Old backups still recover. Restore a pre-rotation archive in an isolated
   environment following
   [backup-recovery.md — Restore procedure](../backup-recovery.md#restore-procedure).
   The service resolves the manifest's `key_id` to the retained version
   transparently; nothing extra is needed as long as the version is in the
   keyring. Failure with `BackupKeyMissing` means the keyring lost a version —
   restore the step 1 copy and re-verify.

3. Tamper/wrong-key behavior is unchanged: restoring an archive whose key id
   is absent from the keyring, or whose bytes were altered, fails the GCM
   authentication check and restores nothing.

### 4. After the rotation window

Once all writers have had a chance to publish under the new key (at least one
full scheduled backup cycle), the old key remains required only by the
archives published under it. Update your key inventory: which key ids exist,
which archives depend on each id, and where the recovery copies live.

## Independent recovery copy (ADR-0013 §9)

The keyring must not exist only on the production host: if the host is lost,
the archives are meaningless without it.

- Copy the keyring (and its history of `rotate` outputs) to storage outside
  the host and outside the backup transport itself — a different credential
  domain than the backup archives, so that theft of the backup store does not
  hand over the keyring too.
- Re-copy after **every** rotation (and after `init`), because rotation adds
  the only copy of the *new* key; losing the keyring before the next backup
  cycle loses the old keys as well.
- Treat the recovery copy as secret material at the same sensitivity level as
  the master-password recovery material (it decrypts every credential in the
  archive).

## Compromised key handling (ADR-0013 §8)

A suspected compromise of key version `K` does **not** allow deleting `K`,
because archives sealed under `K` are still the recovery baseline:

1. Rotate to a new version immediately (`rotate --key-id <new>`).
2. Re-publish a fresh backup under the new key, then verify it restores in an
   isolated environment.
3. Re-encrypt the archives you must keep long-term: restore each archive under
   `K` in isolation and re-publish it (this produces a new archive sealed with
   the current key). Until an archive is re-published, `K` stays in the
   keyring.
4. Only after every archive under `K` has been replaced or reached the end of
   its retention, retire `K` (next section).
5. Record the incident in your audit trail; keyring changes are file changes,
   not API events, so the operator log is the evidence.

## Retiring a key version

Retirement is manual and lossy: once a version leaves the keyring, backups
sealed under it can never be decrypted again.

1. Confirm no archive still in the retention window names the version in its
   manifest:

   ```bash
   for z in backups/*.zip; do unzip -p "$z" manifest.json 2>/dev/null | grep -l '"key_id": "v1"' >/dev/null && echo "$z"; done
   ```

   (Adapt the directory; legacy pre-encryption archives have no manifest and
   need no key.)
2. Record the decision (who, when, which id, where the final independent copy
   of that key lives) in the deployment's operations log.
3. Consider keeping the retired key in the recovery copy even after removing
   it from the production keyring: recovery storage can be a superset.

## Related documents

- [Backup and offline recovery](../backup-recovery.md) — encryption overview,
  restore procedure (which decrypts historical archives transparently),
  master-password rotation, `ENCRYPTION_KEY`/`SECRET_KEY` rotation.
- ADR-0013 §8 (Backup Key Rotation) and §9 (Independent Recovery Storage) —
  the policy this runbook implements. See `docs/adr/` in the repository
  working tree for the ADR text.
