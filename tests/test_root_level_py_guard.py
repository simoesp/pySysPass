"""Pytest guard that fails if new *.py files appear at the repo root.

Allowlist: init_db.py (legitimate entry point).
"""
import pytest
from pathlib import Path


REPO_ROOT = Path(__file__).parent.parent  # parent of tests/ = repo root
# Allowlist of legitimate .py files at repo root (already exist from before this guard)
ALLOWLIST = {"init_db.py"}


def test_repo_root_py_file_guard():
    """Guard: fail if unexpected .py files exist at repo root."""
    root_py_files = set()
    for f in REPO_ROOT.glob("*.py"):
        root_py_files.add(f.name)

    unexpected = root_py_files - ALLOWLIST
    assert not unexpected, (
        f"Guard: unexpected .py files at repo root: {unexpected} "
        f"(allowlist: {ALLOWLIST}). "
        f"Remove or move these files to tests/ directory."
    )

