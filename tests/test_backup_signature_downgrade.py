"""C4-SIG regression tests: signature-downgrade path closed (owner decision 2026-11-28 §6).

Defect: with a verification keyring configured and BACKUP_REQUIRE_SIGNATURE
unset, an archive whose manifest had BOTH ``signature`` and ``signing_key_id``
stripped restored unsigned (the HMAC covers ciphertexts, not the manifest).

Policy under test: a configured verification keyring (argument or env) IMPLIES
the signature is required — missing signature, unknown key and invalid
signature all fail closed, and no path falls back to unsigned restoration
after a signature failure. The only exception is the explicit per-archive
legacy allowance pinned to the archive's sha256, which normal restore never
consults.
"""
import base64
import hashlib
import json
import os
import shutil
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core import backup_crypto
from app.services.backup_service import BackupService

KEY_HEX_A = "a" * 64


# ── Helpers ───────────────────────────────────────────────────────────────────

def _keyring(tmp_path: Path) -> Path:
    path = tmp_path / "backup-keyring.json"
    path.write_text(json.dumps({"current": "v1", "keys": {"v1": KEY_HEX_A}}))
    os.chmod(path, 0o600)
    return path


def _ed25519_entry(private_key: Ed25519PrivateKey | None = None) -> dict:
    private_key = private_key or Ed25519PrivateKey.generate()
    return {
        "private": base64.b64encode(private_key.private_bytes_raw()).decode("ascii"),
        "public": base64.b64encode(private_key.public_key().public_bytes_raw()).decode("ascii"),
    }


def _signing_keyring(tmp_path: Path, keys: dict | None = None, current: str = "sig-v1",
                     private_key: Ed25519PrivateKey | None = None) -> Path:
    path = tmp_path / "backup-signing-keyring.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if keys is None:
        keys = {current: _ed25519_entry(private_key)}
    path.write_text(json.dumps({"current": current, "keys": keys}))
    os.chmod(path, 0o600)
    return path


def _verification_keyring(tmp_path: Path, public_b64: str, key_id: str = "sig-v1") -> Path:
    path = tmp_path / "backup-verification-keyring.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"current": key_id, "keys": {key_id: {"public": public_b64}}}))
    os.chmod(path, 0o600)
    return path


def _env(monkeypatch, tmp_path: Path, *, signing: Path | None, verification: Path, require=None):
    """Configure the deployment environment for create/restore."""
    monkeypatch.setenv(backup_crypto.KEYRING_ENV, str(_keyring(tmp_path)))
    monkeypatch.delenv(backup_crypto.EXCEPTION_ENV, raising=False)
    monkeypatch.delenv(backup_crypto.SIGNING_KEYRING_ENV, raising=False)
    monkeypatch.delenv(backup_crypto.REQUIRE_SIGNATURE_ENV, raising=False)
    if signing is not None:
        monkeypatch.setenv(backup_crypto.SIGNING_KEYRING_ENV, str(signing))
    monkeypatch.setenv(backup_crypto.VERIFICATION_KEYRING_ENV, str(verification))
    if require is not None:
        monkeypatch.setenv(backup_crypto.REQUIRE_SIGNATURE_ENV, require)


def _data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    (data / "secret.txt").write_text("hunter2", encoding="utf-8")
    return data


def _reset_data(tmp_path: Path) -> None:
    shutil.rmtree(tmp_path / "data", ignore_errors=True)
    (tmp_path / "data").mkdir()


def _rewrite_manifest(archive_path: Path, mutator) -> None:
    """Apply ``mutator`` to the manifest and rewrite the archive with it."""
    with zipfile.ZipFile(archive_path, "r") as zf:
        members = {n: zf.read(n) for n in zf.namelist()}
    manifest = json.loads(members[backup_crypto.MANIFEST_NAME].decode("utf-8"))
    mutator(manifest)
    members[backup_crypto.MANIFEST_NAME] = json.dumps(manifest, indent=2).encode("utf-8")
    with zipfile.ZipFile(archive_path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)


def _make_signed_backup(tmp_path, monkeypatch) -> tuple[BackupService, dict, Path, Path]:
    """Create a signed encrypted backup; returns (service, backup, path, signing_kr)."""
    monkeypatch.chdir(tmp_path)
    signing_kr = _signing_keyring(tmp_path / "sig")
    verify_kr = _verification_keyring(
        tmp_path / "ver",
        json.loads(signing_kr.read_text())["keys"]["sig-v1"]["public"],
    )
    _env(monkeypatch, tmp_path, signing=signing_kr, verification=verify_kr)
    _data_dir(tmp_path)
    service = BackupService(backup_dir=str(tmp_path / "backups"))
    backup = service.create_full_backup()
    return service, backup, Path(backup["path"]), signing_kr


def _make_unsigned_backup(tmp_path, monkeypatch) -> tuple[BackupService, dict, Path, Ed25519PrivateKey]:
    """Create an encrypted backup with NO signing keyring (pre-signing legacy).

    The deployment verification keyring trusts the returned private key, so
    the same key can later re-sign the archive into a normally restorable
    copy.
    """
    monkeypatch.chdir(tmp_path)
    trusted = Ed25519PrivateKey.generate()
    verify_kr = _verification_keyring(tmp_path / "ver", _ed25519_entry(trusted)["public"])
    _env(monkeypatch, tmp_path, signing=None, verification=verify_kr)
    _data_dir(tmp_path)
    service = BackupService(backup_dir=str(tmp_path / "backups"))
    backup = service.create_full_backup()
    return service, backup, Path(backup["path"]), trusted


# ── 1. Verification keyring implies the signature requirement ────────────────

@pytest.mark.parametrize("stripped", [
    ["signature"],                      # signature only
    ["signing_key_id"],                 # signing key id only
    ["signature", "signing_key_id"],    # both (the PR #88 downgrade defect)
], ids=["signature-only", "keyid-only", "both-stripped"])
def test_stripped_signature_rejected_with_keyring(tmp_path, monkeypatch, stripped):
    """A manifest stripped of its signature fields fails closed when a
    verification keyring is configured, even with BACKUP_REQUIRE_SIGNATURE
    unset — no unsigned-restore downgrade (owner §6)."""
    service, backup, archive_path, _ = _make_signed_backup(tmp_path, monkeypatch)
    _rewrite_manifest(archive_path, lambda m: [m.pop(f, None) for f in stripped])

    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="signature|authenticity|verification"):
        service.restore_backup(backup["filename"], offline=True)
    assert not (tmp_path / "data" / "secret.txt").exists()


def test_tampered_signature_rejected(tmp_path, monkeypatch):
    """A flipped signature byte fails closed; no fallback to unsigned restore."""
    service, backup, archive_path, _ = _make_signed_backup(tmp_path, monkeypatch)

    def tamper(manifest: dict) -> None:
        raw = bytearray(base64.b64decode(manifest["signature"]))
        raw[0] ^= 0xFF
        manifest["signature"] = base64.b64encode(bytes(raw)).decode("ascii")

    _rewrite_manifest(archive_path, tamper)
    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="signature verification failed"):
        service.restore_backup(backup["filename"], offline=True)


def test_foreign_signature_rejected(tmp_path, monkeypatch):
    """A signature made by a key outside the verification keyring fails closed."""
    service, backup, archive_path, _ = _make_signed_backup(tmp_path, monkeypatch)

    def forge(manifest: dict) -> None:
        foreign = Ed25519PrivateKey.generate()
        manifest.pop("signature", None)
        sig = backup_crypto.sign_manifest(manifest, foreign)
        manifest["signature"] = base64.b64encode(sig).decode("ascii")

    _rewrite_manifest(archive_path, forge)
    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="signature verification failed"):
        service.restore_backup(backup["filename"], offline=True)


def test_unknown_signing_key_rejected(tmp_path, monkeypatch):
    """An unknown signing_key_id over a valid signature fails closed."""
    service, backup, archive_path, _ = _make_signed_backup(tmp_path, monkeypatch)
    _rewrite_manifest(archive_path, lambda m: m.update(signing_key_id="sig-unknown"))
    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="not found in verification keyring"):
        service.restore_backup(backup["filename"], offline=True)


def test_valid_signed_restore_succeeds(tmp_path, monkeypatch):
    """A properly signed archive restores normally under the same policy."""
    service, backup, _, _ = _make_signed_backup(tmp_path, monkeypatch)
    _reset_data(tmp_path)
    result = service.restore_backup(backup["filename"], offline=True)
    assert result["data_restored"] is True
    assert result["encrypted"] is True
    assert (tmp_path / "data" / "secret.txt").read_text() == "hunter2"
    assert "legacy_unsigned_allowance" not in result


def test_never_signed_archive_rejected_by_keyring(tmp_path, monkeypatch):
    """An archive created without any signing keyring is ALSO rejected when a
    verification keyring is configured: the keyring implies the requirement,
    so neither stripped nor never-signed archives restore unsigned."""
    service, backup, _, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="missing signature"):
        service.restore_backup(backup["filename"], offline=True)


def test_no_fallback_to_unsigned_after_signature_failure(tmp_path, monkeypatch):
    """No path may fall back to unsigned restoration after a signature failure."""
    service, backup, archive_path, _ = _make_signed_backup(tmp_path, monkeypatch)

    def tamper(manifest: dict) -> None:
        raw = bytearray(base64.b64decode(manifest["signature"]))
        raw[-1] ^= 0x01
        manifest["signature"] = base64.b64encode(bytes(raw)).decode("ascii")

    _rewrite_manifest(archive_path, tamper)
    _reset_data(tmp_path)

    extracted = []
    original = BackupService._extract_archive

    def spy(self, archive_path, target_dir, legacy_allowance_sha256=None):
        manifest, receipt = original(self, archive_path, target_dir, legacy_allowance_sha256)
        extracted.append(receipt)
        return manifest, receipt

    monkeypatch.setattr(BackupService, "_extract_archive", spy)
    with pytest.raises(RuntimeError):
        service.restore_backup(backup["filename"], offline=True)
    # verification raised before extraction: the archive was never extracted,
    # so no unsigned restore happened
    assert extracted == []


def test_require_signature_still_enforced_without_keyring(tmp_path, monkeypatch):
    """BACKUP_REQUIRE_SIGNATURE with no keyring still fails closed (unchanged)."""
    service, backup, _, _ = _make_signed_backup(tmp_path, monkeypatch)
    monkeypatch.delenv(backup_crypto.VERIFICATION_KEYRING_ENV)
    monkeypatch.setenv(backup_crypto.REQUIRE_SIGNATURE_ENV, "true")
    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="verification keyring|required"):
        service.restore_backup(backup["filename"], offline=True)


# ── 2. Legacy compatibility procedure (per-archive digest allowance) ─────────

def test_legacy_allowance_accepts_pinned_unsigned_archive(tmp_path, monkeypatch):
    """The explicit procedure restores EXACTLY the digest-pinned unsigned
    archive: GCM key authentication and HMAC integrity stay enforced, a
    receipt is returned and the payload lands."""
    service, backup, archive_path, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    digest = backup_crypto.archive_sha256(archive_path)

    _reset_data(tmp_path)
    result = service.restore_backup(backup["filename"], offline=True, legacy_allowance_sha256=digest)
    assert result["data_restored"] is True
    assert result["encrypted"] is True
    assert (tmp_path / "data" / "secret.txt").read_text() == "hunter2"

    receipt = result["legacy_unsigned_allowance"]
    assert receipt["action"] == backup_crypto.LEGACY_AUDIT_ACTION
    assert receipt["sha256"] == digest
    assert receipt["hmac_verified"] is True
    assert receipt["key_id"] == "v1"
    assert receipt["signed_at_creation"] is False
    assert receipt["restored_unsigned"] is True


def test_legacy_allowance_accepts_uppercase_digest(tmp_path, monkeypatch):
    service, backup, archive_path, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    digest = backup_crypto.archive_sha256(archive_path).upper()
    _reset_data(tmp_path)
    result = service.restore_backup(backup["filename"], offline=True, legacy_allowance_sha256=digest)
    assert result["data_restored"] is True


def test_legacy_allowance_rejects_other_unsigned_archive(tmp_path, monkeypatch):
    """The allowance is pinned to ONE archive's sha256: any other unsigned
    archive is rejected, even when both are structurally identical."""
    service, backup_a, path_a, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    digest_a = backup_crypto.archive_sha256(path_a)

    _reset_data(tmp_path)
    (tmp_path / "data" / "other.txt").write_text("second", encoding="utf-8")
    backup_b = service.create_full_backup()
    assert Path(backup_b["path"]) != path_a

    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="sha256 does not match|does not match this archive"):
        service.restore_backup(backup_b["filename"], offline=True, legacy_allowance_sha256=digest_a)


def test_legacy_allowance_rejects_tampered_archive(tmp_path, monkeypatch):
    """Editing the archive after pinning voids the allowance (digest check)."""
    service, backup, archive_path, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    digest = backup_crypto.archive_sha256(archive_path)
    _rewrite_manifest(archive_path, lambda m: m.update(created_at="2020-01-01T00:00:00"))
    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="sha256 does not match|does not match this archive"):
        service.restore_backup(backup["filename"], offline=True, legacy_allowance_sha256=digest)


def test_legacy_allowance_still_enforces_hmac(tmp_path, monkeypatch):
    """A tampered ciphertext rejected under a re-pinned digest proves the
    allowance keeps GCM/HMAC integrity enforcement (only authenticity is
    relaxed, and only for the pinned archive)."""
    service, backup, archive_path, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    with zipfile.ZipFile(archive_path, "r") as zf:
        members = {n: zf.read(n) for n in zf.namelist()}
    payload_name = next(n for n in members if n != backup_crypto.MANIFEST_NAME)
    raw = bytearray(members[payload_name])
    raw[0] ^= 0x01
    members[payload_name] = bytes(raw)
    with zipfile.ZipFile(archive_path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)

    new_digest = backup_crypto.archive_sha256(archive_path)
    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="verification failed|authentication|HMAC|tampered"):
        service.restore_backup(backup["filename"], offline=True, legacy_allowance_sha256=new_digest)


def test_legacy_allowance_rejects_signed_archive(tmp_path, monkeypatch):
    """The procedure is only for unsigned archives — applying it to a signed
    one is refused rather than silently weakening the signature check."""
    service, backup, archive_path, _ = _make_signed_backup(tmp_path, monkeypatch)
    digest = backup_crypto.archive_sha256(archive_path)
    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="only for unsigned"):
        service.restore_backup(backup["filename"], offline=True, legacy_allowance_sha256=digest)


def test_legacy_allowance_emits_audit_record(tmp_path, monkeypatch):
    """Every consumed allowance writes a warning log AND a JSONL audit record."""
    service, backup, archive_path, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    digest = backup_crypto.archive_sha256(archive_path)
    audit = tmp_path / "legacy-audit.jsonl"
    monkeypatch.setenv(backup_crypto.LEGACY_AUDIT_PATH_ENV, str(audit))

    _reset_data(tmp_path)
    result = service.restore_backup(backup["filename"], offline=True, legacy_allowance_sha256=digest)
    record = json.loads(audit.read_text(encoding="utf-8").splitlines()[-1])
    assert record["action"] == backup_crypto.LEGACY_AUDIT_ACTION
    assert record["sha256"] == digest
    assert record["archive"] == backup["filename"]
    assert record["hmac_verified"] is True
    assert result["legacy_unsigned_allowance"]["sha256"] == digest


def test_legacy_procedure_never_consulted_by_normal_restore(tmp_path, monkeypatch):
    """Normal restore never applies a pinned allowance even while the legacy
    env pins an archive: the downgrade stays impossible globally."""
    service, backup, archive_path, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    digest = backup_crypto.archive_sha256(archive_path)
    monkeypatch.setenv(backup_crypto.LEGACY_ALLOWANCE_ENV, digest)

    _reset_data(tmp_path)
    with pytest.raises(RuntimeError, match="missing signature"):
        service.restore_backup(backup["filename"], offline=True)


def test_legacy_allowance_requires_valid_digest_format(tmp_path, monkeypatch):
    _, backup, _, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    with pytest.raises(RuntimeError, match="64-hex-digit"):
        backup_crypto.verify_archive_with_legacy_allowance(
            Path(backup["path"]), "deadbeef",
        )


# ── 3. Re-signing the legacy archive ─────────────────────────────────────────

def test_resign_produces_normally_restorable_copy(tmp_path, monkeypatch):
    """The recommended remediation: the allowance restores the legacy archive,
    re-signing publishes a signed copy that then restores through the NORMAL
    fail-closed path, and the original stays byte-identical."""
    service, backup, archive_path, _trusted = _make_unsigned_backup(tmp_path, monkeypatch)
    digest = backup_crypto.archive_sha256(archive_path)

    _reset_data(tmp_path)
    result = service.restore_backup(backup["filename"], offline=True, legacy_allowance_sha256=digest)
    assert result["data_restored"] is True

    # re-sign with the key the deployment verification keyring already trusts
    signing_kr = _signing_keyring(tmp_path / "sig2", private_key=_trusted)
    monkeypatch.setenv(backup_crypto.SIGNING_KEYRING_ENV, str(signing_kr))
    new_name = "resigned-" + backup["filename"]
    info = service.resign_legacy_backup(backup["filename"], new_name)
    assert info["signing_key_id"] == "sig-v1"
    assert info["sha256"] != digest

    # the signed copy restores with NO allowance under the keyring policy
    _reset_data(tmp_path)
    result = service.restore_backup(new_name, offline=True)
    assert result["data_restored"] is True
    assert "legacy_unsigned_allowance" not in result
    assert (tmp_path / "data" / "secret.txt").read_text() == "hunter2"

    # original untouched: pinned digest still identifies it
    assert backup_crypto.archive_sha256(archive_path) == digest


def test_resign_rejects_already_signed(tmp_path, monkeypatch):
    service, backup, _, _ = _make_signed_backup(tmp_path, monkeypatch)
    signing_kr = _signing_keyring(tmp_path / "sig2")
    monkeypatch.setenv(backup_crypto.SIGNING_KEYRING_ENV, str(signing_kr))
    with pytest.raises(RuntimeError, match="already carries a signature"):
        service.resign_legacy_backup(backup["filename"], "resigned-" + backup["filename"])


# ── 4. Core-level primitives ─────────────────────────────────────────────────

def test_archive_sha256_matches_hashlib(tmp_path):
    payload = b"archive-bytes\x00\xff"
    path = tmp_path / "a.zip"
    path.write_bytes(payload)
    assert backup_crypto.archive_sha256(path) == hashlib.sha256(payload).hexdigest()


def test_core_verify_requires_signature_with_keyring_argument(tmp_path, monkeypatch):
    """The keyring passed as an ARGUMENT (not env) also implies the
    requirement: stripped and never-signed archives both fail closed."""
    service, backup, archive_path, _ = _make_signed_backup(tmp_path, monkeypatch)
    verify_arg = os.environ.get(backup_crypto.VERIFICATION_KEYRING_ENV)
    monkeypatch.delenv(backup_crypto.VERIFICATION_KEYRING_ENV)

    _rewrite_manifest(archive_path, lambda m: m.pop("signature"))
    with pytest.raises(RuntimeError, match="missing signature"):
        backup_crypto.verify_archive_before_extract(
            archive_path,
            encryption_keyring=os.environ.get(backup_crypto.KEYRING_ENV),
            verification_keyring=str(verify_arg),
        )
