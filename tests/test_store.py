"""Persistence tests for the SQLite scan store."""

from __future__ import annotations

from pathlib import Path

import pytest

from oracle.errors import NotFound, StoreError
from oracle.store import (
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_QUEUED,
    STATUS_RUNNING,
    ScanStore,
)


@pytest.fixture()
def store(tmp_path: Path) -> ScanStore:
    return ScanStore(tmp_path / "store.sqlite3")


def test_scan_lifecycle_is_persisted(store: ScanStore) -> None:
    created = store.create_scan(
        "scan-1",
        "http://127.0.0.1:9/search",
        {"samples": 10, "mode": "both"},
        mode="both",
        total_payloads=4,
    )
    assert created["status"] == STATUS_QUEUED
    assert created["request"] == {"samples": 10, "mode": "both"}
    assert created["has_report"] is False

    store.mark_running("scan-1", 4)
    store.set_progress("scan-1", 2, 4)
    running = store.get_scan("scan-1")
    assert running["status"] == STATUS_RUNNING
    assert running["progress_done"] == 2
    assert running["progress_total"] == 4

    store.mark_completed("scan-1", '{"scan_id": "scan-1"}')
    finished = store.get_scan("scan-1")
    assert finished["status"] == STATUS_COMPLETED
    assert finished["has_report"] is True
    assert finished["progress_done"] == finished["progress_total"] == 4
    assert store.get_report("scan-1") == {"scan_id": "scan-1"}


def test_failures_are_recorded_with_the_message(store: ScanStore) -> None:
    store.create_scan("scan-2", "http://127.0.0.1:9/search", {}, mode="timing", total_payloads=2)
    store.mark_failed("scan-2", "target transport failed after retries")
    scan = store.get_scan("scan-2")
    assert scan["status"] == STATUS_FAILED
    assert scan["error"] == "target transport failed after retries"


def test_samples_are_stored_per_arm_and_ordered(store: ScanStore) -> None:
    store.create_scan("scan-3", "http://127.0.0.1:9/search", {}, mode="timing", total_payloads=2)
    store.add_samples("scan-3", "probe-a", [1.0, 2.0, 3.0], [4.0, 5.0])
    # Replaying the same batch must not duplicate rows.
    store.add_samples("scan-3", "probe-a", [1.0, 2.0, 3.0], [4.0, 5.0])
    samples = store.get_samples("scan-3")
    assert samples["probe-a"]["baseline"] == [1.0, 2.0, 3.0]
    assert samples["probe-a"]["probe"] == [4.0, 5.0]
    store.add_samples("scan-3", "probe-b", [7.5], [8.5])
    assert set(store.get_samples("scan-3")) == {"probe-a", "probe-b"}


def test_list_scans_paginates_and_counts(store: ScanStore) -> None:
    for index in range(5):
        store.create_scan(
            f"scan-{index}",
            "http://127.0.0.1:9/search",
            {"index": index},
            mode="timing",
            total_payloads=2,
        )
    page, total = store.list_scans(limit=2, offset=0)
    assert total == 5
    assert len(page) == 2
    second, _ = store.list_scans(limit=2, offset=2)
    assert {item["id"] for item in page}.isdisjoint({item["id"] for item in second})
    with pytest.raises(StoreError):
        store.list_scans(limit=0)
    with pytest.raises(StoreError):
        store.list_scans(offset=-1)


def test_delete_removes_samples_and_reports(store: ScanStore) -> None:
    store.create_scan("scan-4", "http://127.0.0.1:9/search", {}, mode="timing", total_payloads=1)
    store.add_samples("scan-4", "probe", [1.0], [2.0])
    store.mark_completed("scan-4", "{}")
    assert store.delete_scan("scan-4") is True
    assert store.delete_scan("scan-4") is False
    with pytest.raises(NotFound):
        store.get_scan("scan-4")
    assert store.get_samples("scan-4") == {}


def test_missing_scan_and_missing_report_raise_not_found(store: ScanStore) -> None:
    with pytest.raises(NotFound):
        store.get_scan("nope")
    store.create_scan("scan-5", "http://127.0.0.1:9/search", {}, mode="timing", total_payloads=1)
    with pytest.raises(NotFound):
        store.get_report("scan-5")
    assert store.find_scan("nope") is None


def test_purge_finished_keeps_the_newest_entries(store: ScanStore) -> None:
    for index in range(3):
        store.create_scan(
            f"purge-{index}",
            "http://127.0.0.1:9/search",
            {},
            mode="timing",
            total_payloads=1,
        )
        store.mark_completed(f"purge-{index}", "{}")
    removed = store.purge_finished(keep=1)
    assert removed == 2
    remaining, total = store.list_scans(limit=10)
    assert total == 1
    assert len(remaining) == 1


def test_closed_store_and_memory_paths_are_rejected(tmp_path: Path) -> None:
    store = ScanStore(tmp_path / "closed.sqlite3")
    store.close()
    with pytest.raises(StoreError):
        store.get_scan("anything")
    with pytest.raises(StoreError):
        ScanStore(":memory:")
