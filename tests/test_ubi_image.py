"""Verification suite for the UBI-based OpenShift image (Decision 3).

Static checks run everywhere. Image-level checks require a locally built
``syspass-backend:ubi`` image and podman, and are skipped otherwise. The
arbitrary-UID matrix (10001 / 65534) is exercised against the real image.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO_ROOT / "Dockerfile.ubi"
IMAGE = "localhost/syspass-backend:ubi"
# Arbitrary runtime UIDs the image must accept under restricted SCC
# (runAsUser: RunAsAny). Verified locally against the built image.
ARBITRARY_UIDS = (10001, 65534)
WRITABLE_PATHS = ("/app/data", "/app/backups", "/app/plugins")


def _dockerfile_text() -> str:
    return DOCKERFILE.read_text()


def _copy_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip().upper().startswith("COPY")]


# -- static Dockerfile checks ----------------------------------------------

def test_ubi_dockerfile_exists() -> None:
    assert DOCKERFILE.is_file(), "Dockerfile.ubi must exist"


def test_ubi_from_ubi9() -> None:
    assert re.search(
        r"^FROM registry\.access\.redhat\.com/ubi9/", _dockerfile_text(), re.MULTILINE
    ), "Dockerfile.ubi must be based on ubi9/python-311"


def test_ubi_runs_non_root() -> None:
    users = re.findall(r"^USER\s+(\S+)", _dockerfile_text(), re.MULTILINE)
    assert users, "Dockerfile.ubi must declare a USER"
    assert users[-1] not in ("0", "root"), (
        f"final USER must be non-root, got {users[-1]!r}"
    )


def test_ubi_healthcheck_wired() -> None:
    assert "HEALTHCHECK" in _dockerfile_text(), "Dockerfile.ubi must wire a HEALTHCHECK"


def test_ubi_exposes_app_port() -> None:
    assert re.search(r"^EXPOSE\s+8000\b", _dockerfile_text(), re.MULTILINE), (
        "Dockerfile.ubi must expose port 8000"
    )


def test_ubi_declares_writable_paths() -> None:
    text = _dockerfile_text()
    for path in WRITABLE_PATHS:
        assert path in text, f"declared writable path {path} missing from Dockerfile.ubi"


def test_ubi_no_local_secrets_copied() -> None:
    for line in _copy_lines(_dockerfile_text()):
        assert ".env" not in line, f"local secrets must not be copied: {line!r}"
        assert "runtime-config.json" not in line, f"runtime state must not be copied: {line!r}"


# -- image-level checks (require podman + built image) ---------------------

def _image_field(field: str) -> str | None:
    try:
        return subprocess.run(
            ["podman", "inspect", "--format", f"{{{{.Config.{field}}}}}", IMAGE],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def _image_available() -> bool:
    return _image_field("User") is not None


@pytest.mark.skipif(not _image_available(), reason=f"podman image {IMAGE} not built locally")
def test_ubi_image_non_root_user() -> None:
    assert _image_field("User") not in ("0", "root", ""), "image must run non-root"


@pytest.mark.skipif(not _image_available(), reason=f"podman image {IMAGE} not built locally")
def test_ubi_image_healthcheck_configured() -> None:
    assert _image_field("Healthcheck") not in ("<nil>", ""), "image healthcheck must be configured"


@pytest.mark.skipif(not _image_available(), reason=f"podman image {IMAGE} not built locally")
@pytest.mark.parametrize("uid", ARBITRARY_UIDS)
def test_arbitrary_uid_accepted(uid: int) -> None:
    """The image accepts any runtime UID assigned by restricted SCC."""
    result = subprocess.run(
        ["podman", "run", "--user", str(uid), "--network=none", "--rm", IMAGE, "id", "-u"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"image must run as UID {uid}: {result.stderr.strip()}"
    assert result.stdout.strip() == str(uid), (
        f"expected uid {uid}, got {result.stdout.strip()!r}"
    )


@pytest.mark.skipif(not _image_available(), reason=f"podman image {IMAGE} not built locally")
def test_ubi_read_only_rootfs() -> None:
    """Read-only rootfs with only declared writable paths still imports the app."""
    result = subprocess.run(
        ["podman", "run", "--read-only", "--user", "10001", "--network=none", "--rm",
         IMAGE, "python3", "-c", "import app; print('read-only rootfs OK')"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"read-only rootfs run failed: {result.stderr.strip()}"


# -- mounted secrets (secrets_dir) -----------------------------------------

def test_settings_secrets_dir_mounted_files() -> None:
    from app.core.config import Settings

    settings = Settings(
        DATABASE_URL="sqlite://",
        SECRET_KEY="s" * 40,
        ENCRYPTION_KEY="e" * 40,
        TRUSTED_PROXY_HOSTS=["127.0.0.1"],
        DEBUG=False,
    )
    assert settings.model_config.get("secrets_dir") == "/run/secrets", (
        "secrets_dir=/run/secrets must be configured for mounted secret files"
    )
