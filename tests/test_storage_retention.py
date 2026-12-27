"""Phase 1 gate-check tests: config, SQLite WAL DDL, concurrency, and retention."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading

import pytest

from winperfguard.config import (
    AppConfig,
    PORTABLE_FLAG_NAME,
    load_config,
    resolve_app_paths,
    save_config,
)
from winperfguard.storage import (
    ACCESS_DENIED_SENTINEL,
    SECONDS_PER_DAY,
    AnomalyEventRecord,
    MetricsDatabase,
    ProcessCatalogRecord,
    ProcessMetricRecord,
    ProcessSampleRecord,
    run_retention_cleanup,
    should_run_daily_cleanup,
)


def _make_system_metric(ts: int, marker: str | None = None) -> object:
    from winperfguard.storage.db import SystemMetricRecord

    cores = [10.0] * 12
    cores[0] = 45.0
    return SystemMetricRecord(
        timestamp=ts,
        cpu_total_pct=12.9,
        cpu_per_core_json=json.dumps(cores),
        cpu_perf_pct=118.5,
        power_plugged=1,
        cpu_interrupt_pct=0.4,
        cpu_dpc_pct=0.3,
        mem_total_bytes=32 * 1024**3,
        mem_used_bytes=12 * 1024**3,
        mem_pct=37.5,
        swap_pct=1.2,
        disk_read_bytes=1024 * 100,
        disk_write_bytes=1024 * 250,
        disk_busy_pct=14.2,
        disk_avg_read_ms=1.8,
        disk_avg_write_ms=2.4,
        disk_avg_queue_len=0.35,
        sys_drive_free_pct=42.0,
        net_sent_bytes=4096,
        net_recv_bytes=8192,
        gpu_total_pct=None,
        core_max_pct=45.0,
        cores_over_90_count=0,
        timer_jitter_ms=12,
        hung_window_detected=0,
        marker_flag=marker,
    )


def _make_sample(
    ts: int,
    pid: int,
    create_time: float,
    name: str,
    *,
    cpu_pct: float = 5.0,
    cmdline: str | None = "python.exe worker.py",
    exe_path: str | None = r"C:\Tools\python.exe",
    username: str | None = "CORP\\alice",
    access_status: str = "OK",
    ppid: int | None = 4,
    parent_name: str | None = "explorer.exe",
    io_read_count: int = 10,
    io_write_count: int = 5,
) -> ProcessSampleRecord:
    return ProcessSampleRecord(
        catalog=ProcessCatalogRecord(
            pid=pid,
            create_time=create_time,
            ppid=ppid,
            parent_name=parent_name,
            name=name,
            exe_path=exe_path,
            cmdline=cmdline,
            username=username,
            access_status=access_status,
        ),
        metrics=ProcessMetricRecord(
            timestamp=ts,
            status="running",
            cpu_pct=cpu_pct,
            cpu_times_user=1.2,
            cpu_times_sys=0.3,
            num_threads=8,
            rss_bytes=64 * 1024**2,
            vms_bytes=128 * 1024**2,
            io_read_bytes=4096,
            io_write_bytes=2048,
            io_read_count=io_read_count,
            io_write_count=io_write_count,
            gpu_pct=None,
            gpu_shared_mem_bytes=None,
        ),
    )


class TestConfigAndPaths:
    def test_defaults_offline_and_gpu_disabled(self) -> None:
        cfg = AppConfig()
        assert cfg.sampling_interval_sec == 15
        assert cfg.retention_days == 14
        assert cfg.gpu_monitor_enabled is False
        assert cfg.ai_api_enabled is False
        assert cfg.ai_mask_sensitive_info is True
        assert cfg.auto_start_enabled is False
        assert cfg.auto_start_method == "NONE"

    def test_portable_flag_vs_localappdata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_local = tmp_path / "LocalAppData"
        monkeypatch.setenv("LOCALAPPDATA", str(fake_local))
        app_dir = tmp_path / "app"
        app_dir.mkdir()

        normal = resolve_app_paths(app_dir=app_dir)
        assert normal.is_portable is False
        assert normal.data_dir == fake_local / "WinPerfGuard"
        assert normal.db_path == fake_local / "WinPerfGuard" / "winperfguard.db"

        (app_dir / PORTABLE_FLAG_NAME).write_text("", encoding="utf-8")
        portable = resolve_app_paths(app_dir=app_dir)
        assert portable.is_portable is True
        assert portable.data_dir == app_dir.resolve() / "data"
        assert portable.config_path == app_dir.resolve() / "data" / "config.json"

    def test_save_load_roundtrip_and_unknown_key_tolerance(
        self, tmp_path: Path
    ) -> None:
        paths = resolve_app_paths(app_dir=tmp_path, data_dir=tmp_path / "資料")
        cfg = AppConfig(
            sampling_interval_sec=30,
            retention_days=7,
            gpu_monitor_enabled=True,
            auto_start_enabled=True,
            auto_start_method="HKCU_RUN",
            last_export_dir=r"D:\Exports\報告",
        )
        saved_path = save_config(cfg, paths)
        assert saved_path.exists()

        # Inject unknown future key to ensure forward tolerance.
        raw = json.loads(saved_path.read_text(encoding="utf-8"))
        raw["future_unknown_field"] = "ignore-me"
        saved_path.write_text(json.dumps(raw, ensure_ascii=False), encoding="utf-8")

        loaded = load_config(paths)
        assert loaded == cfg

    def test_corrupt_json_falls_back_and_backs_up(self, tmp_path: Path) -> None:
        paths = resolve_app_paths(app_dir=tmp_path, data_dir=tmp_path / "data")
        paths.ensure_dirs()
        paths.config_path.write_text("{not valid json", encoding="utf-8")

        loaded = load_config(paths)
        assert loaded == AppConfig()
        assert paths.config_path.with_name("config.json.corrupt").exists()

    def test_value_clamping_and_validation(self) -> None:
        cfg = AppConfig.from_dict(
            {
                "sampling_interval_sec": 1,
                "retention_days": 999,
                "process_filter_cpu_pct": -5.0,
                "process_filter_rss_mb": -10,
                "process_filter_iops": -3,
                "auto_start_method": "INVALID_MODE",
                "gpu_monitor_enabled": "false",
                "ai_api_enabled": "0",
            }
        )
        assert cfg.sampling_interval_sec == 5
        assert cfg.retention_days == 90
        assert cfg.process_filter_cpu_pct == 0.0
        assert cfg.process_filter_rss_mb == 0.0
        assert cfg.process_filter_iops == 0
        assert cfg.auto_start_method == "NONE"
        assert cfg.gpu_monitor_enabled is False
        assert cfg.ai_api_enabled is False


class TestDatabaseSchemaAndOperations:
    def test_pragmas_tables_indexes_and_fk_enforcement(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "測試資料庫" / "winperfguard.db"
        with MetricsDatabase(db_path) as db:
            db.initialize()
            assert str(db.get_pragma("journal_mode")).lower() == "wal"
            assert db.get_pragma("foreign_keys") == 1
            assert db.get_pragma("auto_vacuum") == 2  # INCREMENTAL
            assert db.get_pragma("cache_size") == -4000
            assert db.get_pragma("synchronous") == 1  # NORMAL

            tables = {
                row[0]
                for row in db.connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table';"
                ).fetchall()
            }
            assert {
                "system_metrics",
                "process_catalog",
                "process_metrics",
                "anomaly_events",
            }.issubset(tables)

            indexes = {
                row[0]
                for row in db.connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='index';"
                ).fetchall()
            }
            assert {
                "idx_proc_metrics_cpu",
                "idx_proc_metrics_iops",
                "idx_proc_metrics_uid",
                "idx_anomaly_time",
                "idx_catalog_lastseen",
            }.issubset(indexes)

            view_cols = [
                row[1]
                for row in db.connection.execute(
                    "PRAGMA table_info(v_process_metrics_full);"
                ).fetchall()
            ]
            assert len(view_cols) == 23
            for col in (
                "timestamp",
                "pid",
                "ppid",
                "parent_name",
                "name",
                "exe_path",
                "cmdline",
                "username",
                "cpu_pct",
                "io_read_count",
                "io_write_count",
                "gpu_pct",
                "gpu_shared_mem_bytes",
                "create_time",
                "access_status",
            ):
                assert col in view_cols

            # System metrics column check including v1.2 disk_avg_queue_len & v1.3 boot_time
            sys_cols = [
                row[1]
                for row in db.connection.execute(
                    "PRAGMA table_info(system_metrics);"
                ).fetchall()
            ]
            assert "disk_avg_queue_len" in sys_cols
            assert "boot_time" in sys_cols
            assert len(sys_cols) == 27

            # FK violation 1: inserting orphan process_metrics row
            with pytest.raises(sqlite3.IntegrityError):
                db.connection.execute(
                    """
                    INSERT INTO process_metrics (timestamp, proc_uid, cpu_pct)
                    VALUES (1000, 99999, 1.0);
                    """
                )

            # FK violation 2: deleting referenced process_catalog row
            db.write_tick_batch(
                _make_system_metric(1000),
                [_make_sample(1000, pid=1234, create_time=10.5, name="worker.exe")],
            )
            with pytest.raises(sqlite3.IntegrityError):
                db.connection.execute(
                    "DELETE FROM process_catalog WHERE pid = 1234;"
                )

    def test_catalog_dedup_pid_reuse_and_access_denied_view(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "winperfguard.db"
        with MetricsDatabase(db_path) as db:
            db.initialize()

            # Tick 1: normal process + partial denied system process
            db.write_tick_batch(
                _make_system_metric(1000, marker="APP_START"),
                [
                    _make_sample(1000, pid=2000, create_time=100.0, name="node.exe", cpu_pct=50.0),
                    _make_sample(
                        1000,
                        pid=500,
                        create_time=1.0,
                        name="MsMpEng.exe",
                        exe_path=ACCESS_DENIED_SENTINEL,
                        cmdline=ACCESS_DENIED_SENTINEL,
                        username=ACCESS_DENIED_SENTINEL,
                        access_status="PARTIAL_DENIED",
                        cpu_pct=15.0,
                    ),
                ],
            )
            # Tick 2: same (pid, create_time) deduplicates; reused PID 2000 gets new row
            db.write_tick_batch(
                _make_system_metric(1015),
                [
                    _make_sample(1015, pid=2000, create_time=100.0, name="node.exe", cpu_pct=65.0),
                    _make_sample(
                        1015,
                        pid=2000,
                        create_time=999.0,
                        name="python.exe",
                        cmdline="python.exe script.py",
                        cpu_pct=10.0,
                    ),
                ],
            )

            catalog_rows = db.connection.execute(
                "SELECT * FROM process_catalog ORDER BY proc_uid;"
            ).fetchall()
            assert len(catalog_rows) == 3

            node_row = [r for r in catalog_rows if r["name"] == "node.exe"][0]
            assert node_row["first_seen_ts"] == 1000
            assert node_row["last_seen_ts"] == 1015

            full_rows = db.query_process_metrics_full(1000, 1015)
            assert len(full_rows) == 4
            denied_rows = [r for r in full_rows if r["name"] == "MsMpEng.exe"]
            assert len(denied_rows) == 1
            assert denied_rows[0]["cmdline"] == ACCESS_DENIED_SENTINEL
            assert denied_rows[0]["access_status"] == "PARTIAL_DENIED"

            # Check anomaly insert/update/query
            ev_id = db.insert_anomaly_event(
                AnomalyEventRecord(
                    start_time=1000,
                    end_time=1015,
                    duration_sec=15,
                    severity="CRITICAL",
                    rule_triggered="RULE_A_MULTI_CORE",
                    affected_cores_json="[0,1,2,3]",
                    evidence_json='{"cores_over_90": 4}',
                    top_pid=2000,
                    top_process_name="node.exe",
                    peak_cpu_pct=380.0,
                    avg_cpu_pct=320.0,
                    root_cause_hint="multi-core saturation",
                )
            )
            db.update_anomaly_event(ev_id, end_time=1045, duration_sec=45)
            events = db.query_anomaly_events(1020, 1050)
            assert len(events) == 1
            assert events[0]["duration_sec"] == 45

            latest = db.get_latest_system_metric()
            assert latest is not None
            assert latest["timestamp"] == 1015

    def test_wal_concurrent_writer_and_readonly_readers_unicode_path(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "測試目錄" / "WinPerfGuard 中文" / "winperfguard.db"
        writer_db = MetricsDatabase(db_path)
        writer_db.initialize()
        # Seed initial row so read-only URI readers can open immediately.
        writer_db.write_tick_batch(
            _make_system_metric(1000),
            [_make_sample(1000, pid=100, create_time=1.0, name="init.exe")],
        )

        errors: list[BaseException] = []
        stop_event = threading.Event()
        num_ticks = 45

        def writer_fn() -> None:
            try:
                for i in range(1, num_ticks + 1):
                    ts = 1000 + i * 15
                    samples = [
                        _make_sample(
                            ts,
                            pid=1000 + j,
                            create_time=float(j),
                            name=f"proc_{j}.exe",
                            cpu_pct=float(j * 5),
                        )
                        for j in range(5)
                    ]
                    events = (
                        [
                            AnomalyEventRecord(
                                start_time=ts,
                                end_time=ts,
                                duration_sec=0,
                                severity="WARNING",
                                rule_triggered="RULE_B_SINGLE_PROC",
                            )
                        ]
                        if i % 10 == 0
                        else None
                    )
                    writer_db.write_tick_batch(
                        _make_system_metric(ts), samples, events
                    )
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)
            finally:
                stop_event.set()

        def reader_fn() -> None:
            try:
                with MetricsDatabase(db_path, read_only=True) as ro_db:
                    assert ro_db.get_pragma("query_only") == 1
                    while not stop_event.is_set():
                        _ = ro_db.query_system_metrics(0, 100_000)
                        _ = ro_db.query_process_metrics_full(0, 100_000)
                        _ = ro_db.query_anomaly_events(0, 100_000)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [
            threading.Thread(target=writer_fn),
            threading.Thread(target=reader_fn),
            threading.Thread(target=reader_fn),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
            assert not t.is_alive()

        assert not errors, f"Unexpected WAL concurrency errors: {errors}"

        with MetricsDatabase(db_path, read_only=True) as ro_check:
            assert len(ro_check.query_system_metrics(0, 100_000)) == num_ticks + 1
            assert len(ro_check.query_process_metrics_full(0, 100_000)) == 1 + num_ticks * 5
            assert len(ro_check.query_anomaly_events(0, 100_000)) == 4

        writer_db.close()

    def test_readonly_rejects_writes_and_cleanup(self, tmp_path: Path) -> None:
        db_path = tmp_path / "winperfguard.db"
        with MetricsDatabase(db_path) as rw:
            rw.initialize()
        with MetricsDatabase(db_path, read_only=True) as ro:
            with pytest.raises(RuntimeError):
                ro.initialize()
            with pytest.raises(RuntimeError):
                ro.write_tick_batch(_make_system_metric(1000), [])
            with pytest.raises(RuntimeError):
                run_retention_cleanup(ro)


class TestRetentionCleanup:
    def test_should_run_daily_cleanup(self) -> None:
        assert should_run_daily_cleanup(None, now_ts=1000.0) is True
        assert should_run_daily_cleanup(1000.0, now_ts=1000.0 + 3600.0) is False
        assert should_run_daily_cleanup(1000.0, now_ts=1000.0 + SECONDS_PER_DAY) is True

    def test_fk_safe_14_day_cleanup_and_guards(self, tmp_path: Path) -> None:
        now_ts = 2_000_000
        cutoff_ts = now_ts - 14 * SECONDS_PER_DAY
        old_ts = cutoff_ts - 60
        new_ts = cutoff_ts + 60

        db_path = tmp_path / "retention.db"
        with MetricsDatabase(db_path) as db:
            db.initialize()

            # Old tick: old-only proc + long-lived proc + guarded proc
            db.write_tick_batch(
                _make_system_metric(old_ts),
                [
                    _make_sample(old_ts, pid=10, create_time=1.0, name="old_only.exe"),
                    _make_sample(old_ts, pid=20, create_time=2.0, name="long_lived.exe"),
                ],
                anomaly_events=[
                    AnomalyEventRecord(
                        start_time=old_ts - 30,
                        end_time=old_ts,
                        duration_sec=30,
                        severity="INFO",
                        rule_triggered="RULE_C_MEM_LEAK",
                    ),
                    AnomalyEventRecord(
                        start_time=old_ts,
                        end_time=new_ts,
                        duration_sec=120,
                        severity="WARNING",
                        rule_triggered="RULE_D_THROTTLING",
                    ),
                ],
            )
            # New tick: long-lived proc continues + guarded proc whose last_seen_ts we force stale
            db.write_tick_batch(
                _make_system_metric(new_ts),
                [
                    _make_sample(new_ts, pid=20, create_time=2.0, name="long_lived.exe"),
                    _make_sample(new_ts, pid=30, create_time=3.0, name="guarded.exe"),
                ],
            )
            # Force guarded.exe's last_seen_ts below cutoff while a recent metric still references it
            with db.connection:
                db.connection.execute(
                    "UPDATE process_catalog SET last_seen_ts = ? WHERE pid = 30;",
                    (old_ts,),
                )

            stats = run_retention_cleanup(db, retention_days=14, now_ts=now_ts)
            assert stats.cutoff_ts == cutoff_ts
            assert stats.deleted_process_metrics == 2
            assert stats.deleted_system_metrics == 1
            assert stats.deleted_anomaly_events == 1
            assert stats.deleted_process_catalog == 1  # only old_only.exe
            assert stats.wal_checkpoint_result[0] == 0

            remaining_cats = {
                row["name"]
                for row in db.connection.execute(
                    "SELECT name FROM process_catalog;"
                ).fetchall()
            }
            assert remaining_cats == {"long_lived.exe", "guarded.exe"}

            remaining_sys = db.query_system_metrics(0, now_ts)
            assert [r["timestamp"] for r in remaining_sys] == [new_ts]

            remaining_ev = db.query_anomaly_events(0, now_ts)
            assert len(remaining_ev) == 1
            assert remaining_ev[0]["rule_triggered"] == "RULE_D_THROTTLING"


def test_phase1_forbidden_and_isolated_imports() -> None:
    """Verify Phase 1 modules pull in zero heavy or GUI/export libraries."""
    code = (
        "import sys; sys.path.insert(0, 'src'); "
        "import winperfguard, winperfguard.config, "
        "winperfguard.storage.db, winperfguard.storage.retention; "
        "forbidden = {'pandas','numpy','matplotlib','scipy','PyQt5','PyQt6',"
        "'PySide6','wmi','weasyprint','docx','fpdf','tkinter'}; "
        "hit = sorted(forbidden & set(sys.modules)); "
        "assert not hit, f'Forbidden imports loaded: {hit}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
