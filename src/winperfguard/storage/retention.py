"""FK-safe 14-day retention cleanup and WAL maintenance for WinPerfGuard v1.2."""

from __future__ import annotations

from dataclasses import dataclass
import time

from winperfguard.storage.db import MetricsDatabase

SECONDS_PER_DAY = 86400
DEFAULT_RETENTION_DAYS = 14
DEFAULT_VACUUM_PAGES = 200


@dataclass(frozen=True)
class RetentionStats:
    """Summary metrics produced by a retention cleanup pass."""

    cutoff_ts: int
    deleted_process_metrics: int
    deleted_system_metrics: int
    deleted_anomaly_events: int
    deleted_process_catalog: int
    wal_checkpoint_result: tuple[int, int, int]
    elapsed_ms: float


def should_run_daily_cleanup(
    last_run_ts: float | None,
    now_ts: float | None = None,
    interval_sec: int = SECONDS_PER_DAY,
) -> bool:
    """Return True when daily cleanup has never run or interval has elapsed."""
    if last_run_ts is None:
        return True
    current = time.time() if now_ts is None else now_ts
    return (current - last_run_ts) >= max(1, interval_sec)


def run_retention_cleanup(
    db: MetricsDatabase,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    now_ts: int | None = None,
    vacuum_pages: int = DEFAULT_VACUUM_PAGES,
) -> RetentionStats:
    """Delete rows older than ``retention_days`` in FK-safe order.

    Deletion sequence (WPG-ARCH-001 v1.2 Section 5):
    1. ``process_metrics`` (child rows)
    2. ``system_metrics``
    3. ``anomaly_events`` (only events whose ``end_time < cutoff_ts``)
    4. Orphan ``process_catalog`` rows (``last_seen_ts < cutoff_ts`` and not
       referenced by any remaining ``process_metrics`` row)
    5. ``PRAGMA incremental_vacuum(<pages>)`` and ``PRAGMA wal_checkpoint(TRUNCATE)``
    """
    if db.read_only:
        raise RuntimeError("Cannot run retention cleanup on a read-only database.")

    started = time.perf_counter()
    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    cutoff_ts = current_ts - max(1, int(retention_days)) * SECONDS_PER_DAY
    pages = max(0, int(vacuum_pages))

    conn = db.connection
    with conn:
        cur = conn.execute(
            "DELETE FROM process_metrics WHERE timestamp < ?;",
            (cutoff_ts,),
        )
        deleted_pm = max(0, cur.rowcount)

        cur = conn.execute(
            "DELETE FROM system_metrics WHERE timestamp < ?;",
            (cutoff_ts,),
        )
        deleted_sm = max(0, cur.rowcount)

        cur = conn.execute(
            "DELETE FROM anomaly_events WHERE end_time < ?;",
            (cutoff_ts,),
        )
        deleted_ae = max(0, cur.rowcount)

        cur = conn.execute(
            """
            DELETE FROM process_catalog
            WHERE last_seen_ts < ?
              AND NOT EXISTS (
                  SELECT 1 FROM process_metrics m
                  WHERE m.proc_uid = process_catalog.proc_uid
              );
            """,
            (cutoff_ts,),
        )
        deleted_pc = max(0, cur.rowcount)

    # Maintenance PRAGMAs must execute outside an active transaction.
    if pages > 0:
        conn.execute(f"PRAGMA incremental_vacuum({pages});")
    checkpoint_res = db.wal_checkpoint("TRUNCATE")

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return RetentionStats(
        cutoff_ts=cutoff_ts,
        deleted_process_metrics=deleted_pm,
        deleted_system_metrics=deleted_sm,
        deleted_anomaly_events=deleted_ae,
        deleted_process_catalog=deleted_pc,
        wal_checkpoint_result=checkpoint_res,
        elapsed_ms=elapsed_ms,
    )
