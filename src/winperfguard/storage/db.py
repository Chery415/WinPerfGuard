"""SQLite WAL storage engine implementing WinPerfGuard v1.3 DDL.

Strictly uses Python's built-in ``sqlite3`` module.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from typing import Any

VALID_CHECKPOINT_MODES = frozenset({"PASSIVE", "FULL", "RESTART", "TRUNCATE"})
ACCESS_DENIED_SENTINEL = "[ACCESS_DENIED]"

SCHEMA_DDL = """
-- 1. 系統總覽表（每 15 秒 1 筆）
CREATE TABLE IF NOT EXISTS system_metrics (
    timestamp             INTEGER PRIMARY KEY,
    cpu_total_pct         REAL NOT NULL,
    cpu_per_core_json     TEXT NOT NULL,
    cpu_perf_pct          REAL,
    power_plugged         INTEGER,
    cpu_interrupt_pct     REAL,
    cpu_dpc_pct           REAL,
    mem_total_bytes       INTEGER NOT NULL,
    mem_used_bytes        INTEGER NOT NULL,
    mem_pct               REAL NOT NULL,
    swap_pct              REAL NOT NULL,
    disk_read_bytes       INTEGER NOT NULL,
    disk_write_bytes      INTEGER NOT NULL,
    disk_busy_pct         REAL,
    disk_avg_read_ms      REAL,
    disk_avg_write_ms     REAL,
    disk_avg_queue_len    REAL,
    sys_drive_free_pct    REAL,
    net_sent_bytes        INTEGER NOT NULL,
    net_recv_bytes        INTEGER NOT NULL,
    gpu_total_pct         REAL,
    core_max_pct          REAL NOT NULL,
    cores_over_90_count   INTEGER NOT NULL,
    timer_jitter_ms       INTEGER,
    hung_window_detected  INTEGER DEFAULT 0,
    marker_flag           TEXT DEFAULT NULL,
    boot_time             INTEGER
);

-- 2. 行程靜態目錄表（依 pid + create_time 去重，避免重複儲存 cmdline）
CREATE TABLE IF NOT EXISTS process_catalog (
    proc_uid       INTEGER PRIMARY KEY AUTOINCREMENT,
    pid            INTEGER NOT NULL,
    create_time    REAL NOT NULL,
    ppid           INTEGER,
    parent_name    TEXT,
    name           TEXT NOT NULL,
    exe_path       TEXT,
    cmdline        TEXT,
    username       TEXT,
    access_status  TEXT NOT NULL,
    first_seen_ts  INTEGER NOT NULL,
    last_seen_ts   INTEGER NOT NULL,
    UNIQUE(pid, create_time)
);

-- 3. 子程式動態指標表（每 15 秒採樣，含 IOPS 與選配 GPU 欄位）
CREATE TABLE IF NOT EXISTS process_metrics (
    timestamp             INTEGER NOT NULL,
    proc_uid              INTEGER NOT NULL,
    status                TEXT,
    cpu_pct               REAL NOT NULL,
    cpu_times_user        REAL,
    cpu_times_sys         REAL,
    num_threads           INTEGER,
    rss_bytes             INTEGER,
    vms_bytes             INTEGER,
    io_read_bytes         INTEGER,
    io_write_bytes        INTEGER,
    io_read_count         INTEGER,
    io_write_count        INTEGER,
    gpu_pct               REAL,
    gpu_shared_mem_bytes  INTEGER,
    PRIMARY KEY (timestamp, proc_uid),
    FOREIGN KEY (proc_uid) REFERENCES process_catalog(proc_uid)
) WITHOUT ROWID;

-- 4. 異常事件表（涵蓋規則 A 至規則 G）
CREATE TABLE IF NOT EXISTS anomaly_events (
    event_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    start_time          INTEGER NOT NULL,
    end_time            INTEGER NOT NULL,
    duration_sec        INTEGER NOT NULL,
    severity            TEXT NOT NULL,
    rule_triggered      TEXT NOT NULL,
    affected_cores_json TEXT,
    evidence_json       TEXT,
    top_pid             INTEGER,
    top_proc_uid        INTEGER,
    top_process_name    TEXT,
    top_cmdline         TEXT,
    peak_cpu_pct        REAL,
    avg_cpu_pct         REAL,
    root_cause_hint     TEXT
);

-- 索引與完整欄位檢視表
CREATE INDEX IF NOT EXISTS idx_proc_metrics_cpu  ON process_metrics(timestamp, cpu_pct DESC);
CREATE INDEX IF NOT EXISTS idx_proc_metrics_iops ON process_metrics(timestamp, io_read_count DESC, io_write_count DESC);
CREATE INDEX IF NOT EXISTS idx_proc_metrics_uid  ON process_metrics(proc_uid, timestamp);
CREATE INDEX IF NOT EXISTS idx_anomaly_time      ON anomaly_events(start_time, end_time);
CREATE INDEX IF NOT EXISTS idx_catalog_lastseen  ON process_catalog(last_seen_ts);

CREATE VIEW IF NOT EXISTS v_process_metrics_full AS
SELECT m.timestamp, c.pid, c.ppid, c.parent_name, c.name, c.exe_path, c.cmdline,
       c.username, m.status, m.cpu_pct, m.cpu_times_user, m.cpu_times_sys,
       m.num_threads, m.rss_bytes, m.vms_bytes, m.io_read_bytes, m.io_write_bytes,
       m.io_read_count, m.io_write_count, m.gpu_pct, m.gpu_shared_mem_bytes,
       c.create_time, c.access_status
FROM process_metrics m JOIN process_catalog c ON m.proc_uid = c.proc_uid;
"""

_UPSERT_CATALOG_SQL = """
INSERT INTO process_catalog (
    pid, create_time, ppid, parent_name, name, exe_path, cmdline,
    username, access_status, first_seen_ts, last_seen_ts
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(pid, create_time) DO UPDATE SET
    last_seen_ts = MAX(process_catalog.last_seen_ts, excluded.last_seen_ts),
    parent_name = COALESCE(process_catalog.parent_name, excluded.parent_name),
    exe_path = CASE
        WHEN process_catalog.exe_path IS NULL
          OR process_catalog.exe_path = '[ACCESS_DENIED]'
        THEN COALESCE(excluded.exe_path, process_catalog.exe_path)
        ELSE process_catalog.exe_path
    END,
    cmdline = CASE
        WHEN process_catalog.cmdline IS NULL
          OR process_catalog.cmdline = '[ACCESS_DENIED]'
        THEN COALESCE(excluded.cmdline, process_catalog.cmdline)
        ELSE process_catalog.cmdline
    END,
    username = CASE
        WHEN process_catalog.username IS NULL
          OR process_catalog.username = '[ACCESS_DENIED]'
        THEN COALESCE(excluded.username, process_catalog.username)
        ELSE process_catalog.username
    END,
    access_status = CASE
        WHEN excluded.access_status = 'OK' THEN 'OK'
        ELSE process_catalog.access_status
    END
RETURNING proc_uid;
"""

_INSERT_SYSTEM_METRIC_SQL = """
INSERT OR REPLACE INTO system_metrics (
    timestamp, cpu_total_pct, cpu_per_core_json, cpu_perf_pct, power_plugged,
    cpu_interrupt_pct, cpu_dpc_pct, mem_total_bytes, mem_used_bytes, mem_pct,
    swap_pct, disk_read_bytes, disk_write_bytes, disk_busy_pct,
    disk_avg_read_ms, disk_avg_write_ms, disk_avg_queue_len,
    sys_drive_free_pct, net_sent_bytes, net_recv_bytes, gpu_total_pct,
    core_max_pct, cores_over_90_count, timer_jitter_ms,
    hung_window_detected, marker_flag, boot_time
) VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
    ?, ?, ?, ?, ?, ?, ?
);
"""

_INSERT_PROCESS_METRIC_SQL = """
INSERT OR REPLACE INTO process_metrics (
    timestamp, proc_uid, status, cpu_pct, cpu_times_user, cpu_times_sys,
    num_threads, rss_bytes, vms_bytes, io_read_bytes, io_write_bytes,
    io_read_count, io_write_count, gpu_pct, gpu_shared_mem_bytes
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""

_INSERT_ANOMALY_SQL = """
INSERT INTO anomaly_events (
    start_time, end_time, duration_sec, severity, rule_triggered,
    affected_cores_json, evidence_json, top_pid, top_proc_uid,
    top_process_name, top_cmdline, peak_cpu_pct, avg_cpu_pct, root_cause_hint
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""


@dataclass
class SystemMetricRecord:
    """Single 15-second system snapshot row matching ``system_metrics``."""

    timestamp: int
    cpu_total_pct: float
    cpu_per_core_json: str
    mem_total_bytes: int
    mem_used_bytes: int
    mem_pct: float
    swap_pct: float
    disk_read_bytes: int
    disk_write_bytes: int
    net_sent_bytes: int
    net_recv_bytes: int
    core_max_pct: float
    cores_over_90_count: int
    cpu_perf_pct: float | None = None
    power_plugged: int | None = None
    cpu_interrupt_pct: float | None = None
    cpu_dpc_pct: float | None = None
    disk_busy_pct: float | None = None
    disk_avg_read_ms: float | None = None
    disk_avg_write_ms: float | None = None
    disk_avg_queue_len: float | None = None
    sys_drive_free_pct: float | None = None
    gpu_total_pct: float | None = None
    timer_jitter_ms: int | None = None
    hung_window_detected: int = 0
    marker_flag: str | None = None
    boot_time: int | None = None

    def as_tuple(self) -> tuple[Any, ...]:
        return (
            self.timestamp,
            self.cpu_total_pct,
            self.cpu_per_core_json,
            self.cpu_perf_pct,
            self.power_plugged,
            self.cpu_interrupt_pct,
            self.cpu_dpc_pct,
            self.mem_total_bytes,
            self.mem_used_bytes,
            self.mem_pct,
            self.swap_pct,
            self.disk_read_bytes,
            self.disk_write_bytes,
            self.disk_busy_pct,
            self.disk_avg_read_ms,
            self.disk_avg_write_ms,
            self.disk_avg_queue_len,
            self.sys_drive_free_pct,
            self.net_sent_bytes,
            self.net_recv_bytes,
            self.gpu_total_pct,
            self.core_max_pct,
            self.cores_over_90_count,
            self.timer_jitter_ms,
            self.hung_window_detected,
            self.marker_flag,
            self.boot_time,
        )


@dataclass
class ProcessCatalogRecord:
    """Static process identity fields stored once per ``(pid, create_time)``."""

    pid: int
    create_time: float
    name: str
    access_status: str = "OK"
    ppid: int | None = None
    parent_name: str | None = None
    exe_path: str | None = None
    cmdline: str | None = None
    username: str | None = None


@dataclass
class ProcessMetricRecord:
    """Dynamic per-tick process metrics matching ``process_metrics``."""

    timestamp: int
    cpu_pct: float
    status: str | None = None
    cpu_times_user: float | None = None
    cpu_times_sys: float | None = None
    num_threads: int | None = None
    rss_bytes: int | None = None
    vms_bytes: int | None = None
    io_read_bytes: int | None = None
    io_write_bytes: int | None = None
    io_read_count: int | None = None
    io_write_count: int | None = None
    gpu_pct: float | None = None
    gpu_shared_mem_bytes: int | None = None


@dataclass
class ProcessSampleRecord:
    """Paired static catalog identity and dynamic metrics for a single tick."""

    catalog: ProcessCatalogRecord
    metrics: ProcessMetricRecord


@dataclass
class AnomalyEventRecord:
    """Anomaly event row matching ``anomaly_events`` (Rules A–G)."""

    start_time: int
    end_time: int
    duration_sec: int
    severity: str
    rule_triggered: str
    affected_cores_json: str | None = None
    evidence_json: str | None = None
    top_pid: int | None = None
    top_proc_uid: int | None = None
    top_process_name: str | None = None
    top_cmdline: str | None = None
    peak_cpu_pct: float | None = None
    avg_cpu_pct: float | None = None
    root_cause_hint: str | None = None

    def as_tuple(self) -> tuple[Any, ...]:
        return (
            self.start_time,
            self.end_time,
            self.duration_sec,
            self.severity,
            self.rule_triggered,
            self.affected_cores_json,
            self.evidence_json,
            self.top_pid,
            self.top_proc_uid,
            self.top_process_name,
            self.top_cmdline,
            self.peak_cpu_pct,
            self.avg_cpu_pct,
            self.root_cause_hint,
        )


def _to_readonly_uri(db_path: Path) -> str:
    return f"{db_path.resolve().as_uri()}?mode=ro"


class MetricsDatabase:
    """Manages a SQLite WAL connection for WinPerfGuard v1.2."""

    def __init__(self, db_path: Path | str, read_only: bool = False) -> None:
        self.db_path = Path(db_path)
        self.read_only = read_only

        if read_only:
            uri = _to_readonly_uri(self.db_path)
            self._conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=5.0,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._apply_readonly_pragmas()
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                str(self.db_path),
                timeout=5.0,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._apply_rw_pragmas()

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    def _apply_rw_pragmas(self) -> None:
        # Must run before creating any tables on a brand-new database.
        self._conn.execute("PRAGMA auto_vacuum = INCREMENTAL;")
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute("PRAGMA synchronous = NORMAL;")
        self._conn.execute("PRAGMA cache_size = -4000;")
        self._conn.execute("PRAGMA temp_store = MEMORY;")
        self._conn.execute("PRAGMA busy_timeout = 5000;")
        self._conn.execute("PRAGMA foreign_keys = ON;")

    def _apply_readonly_pragmas(self) -> None:
        self._conn.execute("PRAGMA query_only = ON;")
        self._conn.execute("PRAGMA cache_size = -4000;")
        self._conn.execute("PRAGMA temp_store = MEMORY;")
        self._conn.execute("PRAGMA busy_timeout = 5000;")
        self._conn.execute("PRAGMA foreign_keys = ON;")

    def initialize(self) -> None:
        """Create all v1.3 tables, indexes, and views idempotently and migrate v1.2 DBs."""
        if self.read_only:
            raise RuntimeError("Cannot initialize schema on a read-only database.")
        self._conn.execute("PRAGMA auto_vacuum = INCREMENTAL;")
        with self._conn:
            self._conn.executescript(SCHEMA_DDL)
        # Migrate existing v1.2 databases missing system_metrics.boot_time.
        existing_cols = {
            str(row[1])
            for row in self._conn.execute("PRAGMA table_info(system_metrics);").fetchall()
        }
        if "boot_time" not in existing_cols:
            with self._conn:
                self._conn.execute(
                    "ALTER TABLE system_metrics ADD COLUMN boot_time INTEGER;"
                )
        # executescript commits implicitly; ensure foreign_keys remains ON.
        self._conn.execute("PRAGMA foreign_keys = ON;")

    def get_pragma(self, name: str) -> Any:
        if not name.replace("_", "").isalnum():
            raise ValueError(f"Invalid PRAGMA name: {name!r}")
        row = self._conn.execute(f"PRAGMA {name};").fetchone()
        return row[0] if row is not None else None

    def write_tick_batch(
        self,
        system_metric: SystemMetricRecord,
        process_samples: Sequence[ProcessSampleRecord],
        anomaly_events: Sequence[AnomalyEventRecord] | None = None,
    ) -> int:
        """Atomically persist one 15-second tick snapshot.

        Returns the number of ``process_metrics`` rows written.
        """
        if self.read_only:
            raise RuntimeError("Cannot write to a read-only database.")

        tick_ts = system_metric.timestamp
        with self._conn:
            self._conn.execute(
                _INSERT_SYSTEM_METRIC_SQL, system_metric.as_tuple()
            )

            metric_rows: list[tuple[Any, ...]] = []
            for sample in process_samples:
                cat = sample.catalog
                m = sample.metrics
                cur = self._conn.execute(
                    _UPSERT_CATALOG_SQL,
                    (
                        cat.pid,
                        cat.create_time,
                        cat.ppid,
                        cat.parent_name,
                        cat.name,
                        cat.exe_path,
                        cat.cmdline,
                        cat.username,
                        cat.access_status,
                        tick_ts,
                        tick_ts,
                    ),
                )
                row = cur.fetchone()
                if row is None:
                    raise sqlite3.DatabaseError(
                        f"Failed to upsert process_catalog for pid={cat.pid}"
                    )
                proc_uid = int(row[0])
                metric_rows.append(
                    (
                        m.timestamp,
                        proc_uid,
                        m.status,
                        m.cpu_pct,
                        m.cpu_times_user,
                        m.cpu_times_sys,
                        m.num_threads,
                        m.rss_bytes,
                        m.vms_bytes,
                        m.io_read_bytes,
                        m.io_write_bytes,
                        m.io_read_count,
                        m.io_write_count,
                        m.gpu_pct,
                        m.gpu_shared_mem_bytes,
                    )
                )

            if metric_rows:
                self._conn.executemany(_INSERT_PROCESS_METRIC_SQL, metric_rows)

            if anomaly_events:
                self._conn.executemany(
                    _INSERT_ANOMALY_SQL,
                    [event.as_tuple() for event in anomaly_events],
                )

        return len(metric_rows)

    def insert_anomaly_event(self, event: AnomalyEventRecord) -> int:
        if self.read_only:
            raise RuntimeError("Cannot write to a read-only database.")
        with self._conn:
            cur = self._conn.execute(_INSERT_ANOMALY_SQL, event.as_tuple())
            return int(cur.lastrowid)

    def update_anomaly_event(
        self,
        event_id: int,
        end_time: int,
        duration_sec: int,
        *,
        severity: str | None = None,
        affected_cores_json: str | None = None,
        evidence_json: str | None = None,
        top_pid: int | None = None,
        top_proc_uid: int | None = None,
        top_process_name: str | None = None,
        top_cmdline: str | None = None,
        peak_cpu_pct: float | None = None,
        avg_cpu_pct: float | None = None,
        root_cause_hint: str | None = None,
    ) -> None:
        """Update an active anomaly event with extended duration and evidence."""
        if self.read_only:
            raise RuntimeError("Cannot write to a read-only database.")

        assignments = ["end_time = ?", "duration_sec = ?"]
        params: list[Any] = [end_time, duration_sec]

        optional_fields: tuple[tuple[str, Any], ...] = (
            ("severity", severity),
            ("affected_cores_json", affected_cores_json),
            ("evidence_json", evidence_json),
            ("top_pid", top_pid),
            ("top_proc_uid", top_proc_uid),
            ("top_process_name", top_process_name),
            ("top_cmdline", top_cmdline),
            ("peak_cpu_pct", peak_cpu_pct),
            ("avg_cpu_pct", avg_cpu_pct),
            ("root_cause_hint", root_cause_hint),
        )
        for col, val in optional_fields:
            if val is not None:
                assignments.append(f"{col} = ?")
                params.append(val)

        params.append(event_id)
        sql = f"UPDATE anomaly_events SET {', '.join(assignments)} WHERE event_id = ?;"
        with self._conn:
            self._conn.execute(sql, params)

    def query_system_metrics(
        self, start_ts: int, end_ts: int
    ) -> list[sqlite3.Row]:
        return self._conn.execute(
            """
            SELECT * FROM system_metrics
            WHERE timestamp >= ? AND timestamp <= ?
            ORDER BY timestamp ASC;
            """,
            (start_ts, end_ts),
        ).fetchall()

    def query_process_metrics_full(
        self, start_ts: int, end_ts: int
    ) -> list[sqlite3.Row]:
        return self._conn.execute(
            """
            SELECT * FROM v_process_metrics_full
            WHERE timestamp >= ? AND timestamp <= ?
            ORDER BY timestamp ASC, cpu_pct DESC;
            """,
            (start_ts, end_ts),
        ).fetchall()

    def query_anomaly_events(
        self, start_ts: int, end_ts: int
    ) -> list[sqlite3.Row]:
        """Return anomaly events overlapping ``[start_ts, end_ts]``."""
        return self._conn.execute(
            """
            SELECT * FROM anomaly_events
            WHERE end_time >= ? AND start_time <= ?
            ORDER BY start_time ASC, event_id ASC;
            """,
            (start_ts, end_ts),
        ).fetchall()

    def get_latest_system_metric(self) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT * FROM system_metrics ORDER BY timestamp DESC LIMIT 1;"
        ).fetchone()

    def wal_checkpoint(self, mode: str = "PASSIVE") -> tuple[int, int, int]:
        normalized = mode.strip().upper()
        if normalized not in VALID_CHECKPOINT_MODES:
            raise ValueError(f"Unsupported checkpoint mode: {mode!r}")
        row = self._conn.execute(f"PRAGMA wal_checkpoint({normalized});").fetchone()
        if row is None:
            return (0, 0, 0)
        return (int(row[0]), int(row[1]), int(row[2]))

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> MetricsDatabase:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
