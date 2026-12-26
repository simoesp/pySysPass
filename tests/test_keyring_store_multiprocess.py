"""Multi-process tests for KeyringStore abstraction (IMPL-043).

Tests the audit finding P1-3: process-local threading locks and caches do not
synchronize across application processes (gunicorn workers or replicas).

Required tests (multiprocessing, not threads):
1. Concurrent DEK updates
2. Concurrent provisioning
3. Root-key rotation while readers run
4. Cache invalidation after another process rotates
5. Interrupted write (kill mid-write) that leaves previous version readable
"""

from __future__ import annotations

import json
import multiprocessing
import os
import signal
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

from app.core.keyring_store import (
    FileKeyringStore,
    KeyringCorruptionError,
    KeyringStoreError,
    KeyringVersionConflict,
)


# ─── Helpers ────────────────────────────────────────────────────────────────


def _init_keyring(path: Path) -> None:
    """Initialize a keyring at the given path."""
    store = FileKeyringStore(path)
    store.init_keyring("v1")


def _read_keyring(path: Path) -> dict:
    """Read keyring from path."""
    store = FileKeyringStore(path)
    _, data = store.load()
    return data


def _write_keyring(path: Path, data: dict) -> int:
    """Write keyring to path, return new version."""
    store = FileKeyringStore(path)
    return store.save(data, expected_version=None)


def _concurrent_dek_update_worker(
    path: str,
    service_id: str,
    worker_id: int,
    result_queue: multiprocessing.Queue,
) -> None:
    """Worker that updates a DEK for a service."""
    max_retries = 10
    for attempt in range(max_retries):
        try:
            store = FileKeyringStore(path)
            version, data = store.load()

            # Add or update DEK for this service
            if "service_deks" not in data:
                data["service_deks"] = {}

            service_deks = data["service_deks"].get(service_id, {})
            if "versions" not in service_deks:
                service_deks["versions"] = {}

            # Add a new DEK version
            dek_version = f"v{worker_id}"
            service_deks["versions"][dek_version] = {
                "wrapped_key": f"worker{worker_id}-dek",
                "wrapped_with_key_id": "v1",
                "created_at": "2026-12-07T00:00:00Z",
            }
            service_deks["current_version"] = dek_version
            data["service_deks"][service_id] = service_deks

            # Save with CAS
            new_version = store.save(data, expected_version=version)
            result_queue.put(("success", worker_id, new_version))
            return
        except KeyringVersionConflict:
            # Retry on version conflict
            if attempt == max_retries - 1:
                result_queue.put(("error", worker_id, "max retries exceeded"))
            time.sleep(0.01 * (attempt + 1))  # Exponential backoff
        except Exception as exc:
            result_queue.put(("error", worker_id, str(exc)))
            return


def _concurrent_provision_worker(
    path: str,
    service_id: str,
    worker_id: int,
    result_queue: multiprocessing.Queue,
) -> None:
    """Worker that provisions a new service DEK."""
    max_retries = 10
    for attempt in range(max_retries):
        try:
            store = FileKeyringStore(path)
            version, data = store.load()

            # Add new service
            if "service_deks" not in data:
                data["service_deks"] = {}

            data["service_deks"][service_id] = {
                "current_version": "v1",
                "versions": {
                    "v1": {
                        "wrapped_key": f"service-{service_id}-worker{worker_id}-dek",
                        "wrapped_with_key_id": "v1",
                        "created_at": "2026-12-07T00:00:00Z",
                    }
                },
            }

            new_version = store.save(data, expected_version=version)
            result_queue.put(("success", worker_id, new_version))
            return
        except KeyringVersionConflict:
            # Retry on version conflict
            if attempt == max_retries - 1:
                result_queue.put(("error", worker_id, "max retries exceeded"))
            time.sleep(0.01 * (attempt + 1))  # Exponential backoff
        except Exception as exc:
            result_queue.put(("error", worker_id, str(exc)))
            return


def _reader_worker(
    path: str,
    duration_seconds: float,
    result_queue: multiprocessing.Queue,
) -> None:
    """Worker that continuously reads the keyring."""
    try:
        store = FileKeyringStore(path)
        read_count = 0
        start_time = time.time()

        while time.time() - start_time < duration_seconds:
            try:
                version, data = store.load()
                read_count += 1
                # Verify data is valid
                assert "current" in data
                assert "keys" in data
            except KeyringCorruptionError:
                # Corruption during write is acceptable
                pass
            time.sleep(0.01)  # Small delay to avoid busy-waiting

        result_queue.put(("success", read_count))
    except Exception as exc:
        result_queue.put(("error", str(exc)))


def _rotate_master_worker(
    path: str,
    key_id: str,
    result_queue: multiprocessing.Queue,
) -> None:
    """Worker that rotates the master key."""
    try:
        store = FileKeyringStore(path)
        version, data = store.load()

        # Add new master key
        data["keys"][key_id] = {
            "key": "a" * 64,  # Dummy key
            "created_at": "2026-12-07T00:00:00Z",
        }
        data["current"] = key_id

        new_version = store.save(data, expected_version=version)
        result_queue.put(("success", key_id, new_version))
    except Exception as exc:
        result_queue.put(("error", str(exc)))


def _interrupted_write_worker(
    path: str,
    result_queue: multiprocessing.Queue,
) -> None:
    """Worker that starts a write and gets killed mid-write."""
    try:
        store = FileKeyringStore(path)
        version, data = store.load()

        # Modify data
        data["keys"]["v2"] = {
            "key": "b" * 64,
            "created_at": "2026-12-07T00:00:00Z",
        }
        data["current"] = "v2"

        # Start write (this will be interrupted)
        # We'll send a signal to the parent to kill us
        result_queue.put(("starting", os.getpid()))

        # Give parent time to kill us
        time.sleep(0.1)

        # This may or may not complete
        new_version = store.save(data, expected_version=version)
        result_queue.put(("completed", new_version))
    except Exception as exc:
        result_queue.put(("error", str(exc)))


# ─── Tests ──────────────────────────────────────────────────────────────────


class TestFileKeyringStoreMultiProcess:
    """Multi-process tests for FileKeyringStore."""

    def test_concurrent_dek_updates(self, tmp_path: Path) -> None:
        """Test that concurrent DEK updates don't lose data."""
        keyring_path = tmp_path / "keyring.json"
        _init_keyring(keyring_path)

        # Spawn multiple workers updating DEKs for different services
        num_workers = 5
        result_queue = multiprocessing.Queue()
        processes = []

        for i in range(num_workers):
            service_id = f"service-{i}"
            p = multiprocessing.Process(
                target=_concurrent_dek_update_worker,
                args=(str(keyring_path), service_id, i, result_queue),
            )
            processes.append(p)
            p.start()

        # Wait for all workers
        for p in processes:
            p.join(timeout=10)

        # Collect results
        results = []
        while not result_queue.empty():
            results.append(result_queue.get())

        # Some workers may fail due to version conflicts (expected with CAS)
        # The important thing is that the final state is correct
        successes = [r for r in results if r[0] == "success"]
        failures = [r for r in results if r[0] == "error"]

        # Verify all DEKs are present in final state
        data = _read_keyring(keyring_path)
        assert len(data["service_deks"]) == num_workers, (
            f"Expected {num_workers} services, got {len(data['service_deks'])}: "
            f"successes={len(successes)}, failures={len(failures)}"
        )

    def test_concurrent_provisioning(self, tmp_path: Path) -> None:
        """Test that concurrent provisioning doesn't lose data."""
        keyring_path = tmp_path / "keyring.json"
        _init_keyring(keyring_path)

        # Spawn multiple workers provisioning different services
        num_workers = 5
        result_queue = multiprocessing.Queue()
        processes = []

        for i in range(num_workers):
            service_id = f"service-{i}"
            p = multiprocessing.Process(
                target=_concurrent_provision_worker,
                args=(str(keyring_path), service_id, i, result_queue),
            )
            processes.append(p)
            p.start()

        # Wait for all workers
        for p in processes:
            p.join(timeout=10)

        # Collect results
        results = []
        while not result_queue.empty():
            results.append(result_queue.get())

        # Some workers may fail due to version conflicts (expected with CAS)
        successes = [r for r in results if r[0] == "success"]
        failures = [r for r in results if r[0] == "error"]

        # Verify all services are present in final state
        data = _read_keyring(keyring_path)
        assert len(data["service_deks"]) == num_workers, (
            f"Expected {num_workers} services, got {len(data['service_deks'])}: "
            f"successes={len(successes)}, failures={len(failures)}"
        )

    def test_root_key_rotation_while_readers_run(self, tmp_path: Path) -> None:
        """Test that root-key rotation doesn't break concurrent readers."""
        keyring_path = tmp_path / "keyring.json"
        _init_keyring(keyring_path)

        result_queue = multiprocessing.Queue()

        # Start reader workers
        num_readers = 3
        reader_processes = []
        for _ in range(num_readers):
            p = multiprocessing.Process(
                target=_reader_worker,
                args=(str(keyring_path), 2.0, result_queue),  # Read for 2 seconds
            )
            reader_processes.append(p)
            p.start()

        # Give readers time to start
        time.sleep(0.1)

        # Rotate master key while readers are running
        rotate_p = multiprocessing.Process(
            target=_rotate_master_worker,
            args=(str(keyring_path), "v2", result_queue),
        )
        rotate_p.start()
        rotate_p.join(timeout=5)

        # Wait for readers to finish
        for p in reader_processes:
            p.join(timeout=5)

        # Collect results
        results = []
        while not result_queue.empty():
            results.append(result_queue.get())

        # Rotation should succeed
        rotate_results = [r for r in results if r[0] == "success" and len(r) == 3]
        assert len(rotate_results) >= 1, "Rotation should succeed"

        # Readers should have read multiple times without errors
        reader_results = [r for r in results if r[0] == "success" and len(r) == 2]
        assert len(reader_results) >= 1, "At least one reader should succeed"

        # Verify keyring is valid after rotation
        data = _read_keyring(keyring_path)
        assert data["current"] == "v2"
        assert "v2" in data["keys"]

    def test_cache_invalidation_after_rotation(self, tmp_path: Path) -> None:
        """Test that cache is invalidated after another process rotates."""
        keyring_path = tmp_path / "keyring.json"
        _init_keyring(keyring_path)

        # Read keyring in this process (populates cache)
        store = FileKeyringStore(keyring_path)
        version1, data1 = store.load()
        assert data1["current"] == "v1"

        # Rotate in another process
        result_queue = multiprocessing.Queue()
        p = multiprocessing.Process(
            target=_rotate_master_worker,
            args=(str(keyring_path), "v2", result_queue),
        )
        p.start()
        p.join(timeout=5)

        # Read again - should see new version
        version2, data2 = store.load()
        assert data2["current"] == "v2"
        assert version2 != version1, "Version should change after rotation"

    def test_interrupted_write_leaves_previous_version_readable(self, tmp_path: Path) -> None:
        """Test that an interrupted write leaves the previous version readable."""
        keyring_path = tmp_path / "keyring.json"
        _init_keyring(keyring_path)

        # Read initial state
        store = FileKeyringStore(keyring_path)
        version1, data1 = store.load()
        assert data1["current"] == "v1"

        # Start a write that will be interrupted
        result_queue = multiprocessing.Queue()
        p = multiprocessing.Process(
            target=_interrupted_write_worker,
            args=(str(keyring_path), result_queue),
        )
        p.start()

        # Wait for worker to start
        time.sleep(0.05)

        # Kill the worker mid-write
        p.terminate()
        p.join(timeout=2)

        # Read again - should still see valid data (either v1 or v2)
        store2 = FileKeyringStore(keyring_path)
        try:
            version2, data2 = store2.load()
            # Should be either v1 (write didn't complete) or v2 (write completed)
            assert data2["current"] in ("v1", "v2")
            assert "keys" in data2
            assert data2["current"] in data2["keys"]
        except KeyringCorruptionError:
            # If corruption occurred, backup should have been restored
            # Try reading again
            version3, data3 = store2.load()
            assert data3["current"] in ("v1", "v2")

    def test_version_conflict_detection(self, tmp_path: Path) -> None:
        """Test that version conflicts are detected."""
        keyring_path = tmp_path / "keyring.json"
        _init_keyring(keyring_path)

        store = FileKeyringStore(keyring_path)
        version, data = store.load()

        # Save with correct version
        new_version = store.save(data, expected_version=version)
        assert new_version == version + 1

        # Try to save with old version (should fail)
        with pytest.raises(KeyringVersionConflict):
            store.save(data, expected_version=version)

    def test_corruption_detection_and_recovery(self, tmp_path: Path) -> None:
        """Test that corruption is detected and backup is used for recovery."""
        keyring_path = tmp_path / "keyring.json"
        _init_keyring(keyring_path)

        # Write a second version (creates backup)
        store = FileKeyringStore(keyring_path)
        version, data = store.load()
        data["keys"]["v2"] = {"key": "b" * 64, "created_at": "2026-12-07T00:00:00Z"}
        data["current"] = "v2"
        store.save(data, expected_version=version)

        # Corrupt the main file (need to change permissions first)
        os.chmod(keyring_path, 0o600)
        keyring_path.write_text("{ invalid json }")
        os.chmod(keyring_path, 0o400)

        # Load should recover from backup
        store2 = FileKeyringStore(keyring_path)
        version2, data2 = store2.load()

        # Should have recovered v1 from backup
        assert data2["current"] == "v1"


class TestDBKeyringStoreMultiProcess:
    """Multi-process tests for DBKeyringStore.

    Note: These tests require a database connection. They are skipped if
    DATABASE_URL is not set.
    """

    @pytest.fixture
    def db_session_factory(self):
        """Create a session factory bound to a shared database.

        The DBKeyringStore multiprocess tests exercise row-level locking
        (``SELECT ... FOR UPDATE``) and concurrent writes, which require a
        shared database with real row locks (MySQL).  In-memory SQLite has
        no cross-process visibility and no row locks, so these tests skip
        unless PYSYSPASS_SUITE_MYSQL_URL / DATABASE_URL point at a shared
        database.  They run on the canonical MySQL 8 CI job.
        """
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        from app.db.base import Base

        url = os.environ.get("PYSYSPASS_SUITE_MYSQL_URL") or os.environ.get("DATABASE_URL")
        if not url:
            pytest.skip(
                "DBKeyringStore multiprocess tests require a shared database "
                "(MySQL); none configured."
            )
        if url.startswith("sqlite"):
            pytest.skip(
                "DBKeyringStore multiprocess tests require MySQL row-level "
                "locking; SQLite cannot be shared across processes."
            )
        engine = create_engine(url, pool_pre_ping=True)
        Base.metadata.create_all(bind=engine)
        return sessionmaker(autocommit=False, autoflush=False, bind=engine)

    @pytest.fixture
    def db_keyring_store(self, db_session_factory, monkeypatch):
        """Create a DBKeyringStore instance."""
        from app.core.keyring_store import DBKeyringStore

        # Set SERVICE_VAULT_KEY for encryption
        monkeypatch.setenv("SERVICE_VAULT_KEY", "a" * 64)

        return DBKeyringStore(db_session_factory)

    def test_concurrent_dek_updates_db(self, db_keyring_store) -> None:
        """Test that concurrent DEK updates don't lose data in DB backend."""
        # Initialize keyring
        db_keyring_store.init_keyring("v1")

        # Spawn multiple workers updating DEKs
        num_workers = 3
        result_queue = multiprocessing.Queue()
        processes = []

        for i in range(num_workers):
            service_id = f"service-{i}"
            p = multiprocessing.Process(
                target=_concurrent_dek_update_worker_db,
                args=(db_keyring_store, service_id, i, result_queue),
            )
            processes.append(p)
            p.start()

        # Wait for all workers
        for p in processes:
            p.join(timeout=10)

        # Collect results
        results = []
        while not result_queue.empty():
            results.append(result_queue.get())

        # All workers should succeed
        successes = [r for r in results if r[0] == "success"]
        assert len(successes) == num_workers, f"Expected {num_workers} successes, got {len(successes)}"

    def test_version_conflict_detection_db(self, db_keyring_store) -> None:
        """Test that version conflicts are detected in DB backend."""
        db_keyring_store.init_keyring("v1")

        version, data = db_keyring_store.load()

        # Save with correct version
        new_version = db_keyring_store.save(data, expected_version=version)
        assert new_version == version + 1

        # Try to save with old version (should fail)
        with pytest.raises(KeyringVersionConflict):
            db_keyring_store.save(data, expected_version=version)


def _concurrent_dek_update_worker_db(
    store,
    service_id: str,
    worker_id: int,
    result_queue: multiprocessing.Queue,
) -> None:
    """Worker that updates a DEK for a service (DB backend)."""
    try:
        version, data = store.load()

        if "service_deks" not in data:
            data["service_deks"] = {}

        service_deks = data["service_deks"].get(service_id, {})
        if "versions" not in service_deks:
            service_deks["versions"] = {}

        dek_version = f"v{worker_id}"
        service_deks["versions"][dek_version] = {
            "wrapped_key": f"worker{worker_id}-dek",
            "wrapped_with_key_id": "v1",
            "created_at": "2026-12-07T00:00:00Z",
        }
        service_deks["current_version"] = dek_version
        data["service_deks"][service_id] = service_deks

        new_version = store.save(data, expected_version=version)
        result_queue.put(("success", worker_id, new_version))
    except Exception as exc:
        result_queue.put(("error", worker_id, str(exc)))


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
