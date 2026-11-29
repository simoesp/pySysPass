"""Restore a legacy *unsigned* backup archive under an explicit allowance (C4-SIG).

A configured verification keyring (``BACKUP_VERIFICATION_KEYRING``) makes the
Ed25519 manifest signature mandatory: a missing, foreign or invalid signature
fails closed, with no fallback to unsigned restoration. Archives created
before manifest signing existed therefore need this separate operator
procedure — normal restore never consults the allowance, so nothing here can
weaken the standard policy.

    python -m app.restore_legacy_backup <filename> \\
        --sha256 <64-hex digest of the archive> \\
        [--backup-dir ./backups] [--confirm-stopped] [--re-sign]

``--sha256`` pins the allowance to exactly ONE archive (never a global
switch): the allowance only applies while the file's digest matches, so any
edit after pinning voids it. Integrity is still fully enforced: the AES-256
GCM authentication tag confirms the encryption key and every encrypted
member, and the HMAC over the ciphertexts must match.

``--re-sign`` (recommended) first verifies and audits the allowance, then
writes a signed copy ``<filename>.signed.zip`` into the backup directory, so
future restores go through the normal signed path. The original is left
untouched; record the new digest from the JSON output as the provenance link.

The consumed allowance is always emitted as a WARNING log record (and to
``BACKUP_LEGACY_AUDIT_LOG`` as JSONL when set).
"""

import argparse
import json

from app.core.config import settings
from app.services.backup_service import BackupService


def main() -> None:
    parser = argparse.ArgumentParser(description="Restore a legacy unsigned backup under a pinned allowance")
    parser.add_argument("filename", help="Existing ZIP filename in the backup directory")
    parser.add_argument(
        "--sha256",
        required=True,
        help="sha256 (hex) of THIS archive, pinned by the operator review; "
        "the allowance applies only while the digest matches",
    )
    parser.add_argument("--backup-dir", default="./backups")
    parser.add_argument(
        "--re-sign",
        action="store_true",
        help="After a verified allowance restore, publish a signed copy of the archive",
    )
    parser.add_argument(
        "--confirm-stopped",
        action="store_true",
        help="Confirm every application writer is stopped",
    )
    args = parser.parse_args()
    if not args.confirm_stopped:
        parser.error("Stop all Python/PHP application writers, then supply --confirm-stopped")
    service = BackupService(args.backup_dir)
    result = service.restore_backup(
        args.filename,
        settings.DATABASE_URL,
        offline=True,
        legacy_allowance_sha256=args.sha256,
    )
    if args.re_sign:
        result["resigned"] = service.resign_legacy_backup(
            args.filename,
            f"{args.filename}.signed.zip",
        )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
