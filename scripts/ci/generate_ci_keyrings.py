#!/usr/bin/env python3
"""Provision synthetic backup keyrings for CI (ADR-0013, IMPL-028 rehearsal).

Generates three throwaway keyrings into a directory, exactly in the formats
``app.core.backup_crypto`` expects:

- ``backup-keyring.json``: the AES-256-GCM encryption keyring
  ``{"current": "v1", "keys": {"v1": "<64 hex chars>"}}``
- signing/verification keyrings: Ed25519 pairs in the
  ``scripts/generate_backup_signing_key.py`` format
  ``{"current": "sig-v1", "keys": {"sig-v1": {"private": "<b64>", "public": "<b64>"}}}``

The keys are synthetic CI material with no value outside the runner, but the
files are written 0400 so the keyring permission check (ADR-0013) holds.
Nothing is committed and the values never land in job logs.

Usage: python generate_ci_keyrings.py <dir>
"""
import base64
import json
import os
import secrets
import stat
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _write_keyring(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")
    os.chmod(path, stat.S_IRUSR)  # 0400, as ADR-0013 requires


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: generate_ci_keyrings.py <dir>", file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)

    # Backup encryption keyring (AES-256-GCM: 32 bytes as 64 hex chars).
    _write_keyring(out / "backup-keyring.json", {
        "current": "v1",
        "keys": {"v1": secrets.token_hex(32)},
    })

    # Ed25519 signing + verification keyrings (public-only for verification).
    private = Ed25519PrivateKey.generate()
    priv_b64 = base64.b64encode(private.private_bytes_raw()).decode("ascii")
    pub_b64 = base64.b64encode(private.public_key().public_bytes_raw()).decode("ascii")
    _write_keyring(out / "backup-signing-keyring.json", {
        "current": "sig-v1",
        "keys": {"sig-v1": {"private": priv_b64, "public": pub_b64}},
    })
    _write_keyring(out / "backup-verification-keyring.json", {
        "current": "sig-v1",
        "keys": {"sig-v1": {"public": pub_b64}},
    })

    print(f"synthetic CI keyrings written to {out} (encryption, signing, verification)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
