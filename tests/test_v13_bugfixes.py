"""Comprehensive regression & acceptance tests for WinPerfGuard v1.3 (BUG-01..BUG-15)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from winperfguard.analyzer import analyze_window
from winperfguard.collector import ProcessCollector, TickData
from winperfguard.config import AppConfig
from winperfguard.detector import RULE_C_MEM_LEAK, AnomalyEngine
from winperfguard.exporter.ai_bundle_exporter import (
    build_ai_context_summary,
    export_ai_bundle,
)
from winperfguard.exporter.base import mask_sensitive_text
from winperfguard.storage import (
    AnomalyEventRecord,
    MetricsDatabase,
    ProcessCatalogRecord,
    ProcessMetricRecord,
    ProcessSampleRecord,
    SystemMetricRecord,
)

MIB = 1024 * 1024


def _sys_rec(
    ts: int,
    *,
    boot_time: int | None = 1000,
    power_plugged: int = 1,
    cpu_total_pct: float = 20.0,
    mem_pct: float = 55.0,
    cpu_perf_pct: float | None = 100.0,
    sys_drive_free_pct: float | None = 40.0,
    marker_flag: str | None = None,
) -> SystemMetricRecord:
    return SystemMetricRecord(
        timestamp=ts,
        cpu_total_pct=cpu_total_pct,
        cpu_per_core_json=json.dumps([cpu_total_pct] * 12),
        cpu_perf_pct=cpu_perf_pct,
        power_plugged=power_plugged,
        cpu_interrupt_pct=0.2,
        cpu_dpc_pct=0.3,
        mem_total_bytes=32 * 1024**3,
        mem_used_bytes=int(32 * 1024**3 * mem_pct / 100.0),
        mem_pct=mem_pct,
        swap_pct=0.5,
        disk_read_bytes=1024,
        disk_write_bytes=1024,
        disk_busy_pct=5.0,
        disk_avg_read_ms=1.5,
        disk_avg_write_ms=1.5,
        disk_avg_queue_len=0.2,
        sys_drive_free_pct=sys_drive_free_pct,
        net_sent_bytes=100,
        net_recv_bytes=100,
        core_max_pct=cpu_total_pct,
        cores_over_90_count=0,
        timer_jitter_ms=5,
        hung_window_detected=0,
        marker_flag=marker_flag,
        boot_time=boot_time,
    )


def _proc_sample(
    ts: int,
    pid: int,
    create_time: float,
    name: str,
    *,
    ppid: int | None = 4,
    parent_name: str | None = "System",
    exe_path: str | None = r"C:\Apps\app.exe",
    cmdline: str | None = "app.exe --run",
    username: str | None = r"CORP\U00621",
    cpu_pct: float = 10.0,
    rss_mb: float = 100.0,
    read_ops: int = 0,
    write_ops: int = 0,
    read_bytes: int = 0,
    write_bytes: int = 0,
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
            access_status="OK",
        ),
        metrics=ProcessMetricRecord(
            timestamp=ts,
            status="running",
            cpu_pct=cpu_pct,
            cpu_times_user=5.0,
            cpu_times_sys=1.0,
            num_threads=4,
            rss_bytes=int(rss_mb * MIB),
            vms_bytes=int(rss_mb * 2 * MIB),
            io_read_bytes=read_bytes,
            io_write_bytes=write_bytes,
            io_read_count=read_ops,
            io_write_count=write_ops,
        ),
    )


def _tick_for_rule_c(
    ts: int,
    pid: int,
    name: str,
    rss_mb: float,
    *,
    create_time: float = 10.0,
) -> TickData:
    s = _proc_sample(ts, pid, create_time, name, rss_mb=rss_mb, cpu_pct=2.0)
    return TickData(
        system=_sys_rec(ts),
        all_processes=[s],
        filtered_processes=[s],
        is_wake_reset=False,
        logical_cores=12,
        unattributed_cpu_pct=1.0,
        disk_throughput_mb_s=1.0,
    )


class _StaticIoProc:
    def __init__(self, pid: int, create_time: float, io_tuple: tuple[int, int, int, int]) -> None:
        self.pid = pid
        self._ct = create_time
        self.io_tuple = io_tuple

    def create_time(self) -> float:
        return self._ct

    def name(self) -> str:
        return "idle_io.exe"

    def ppid(self) -> int:
        return 4

    def exe(self) -> str:
        return r"C:\Apps\idle_io.exe"

    def cmdline(self) -> list[str]:
        return ["idle_io.exe"]

    def username(self) -> str:
        return r"NT AUTHORITY\SYSTEM"

    def cpu_percent(self, _interval: float | None = None) -> float:
        return 1.0

    def status(self) -> str:
        return "running"

    def cpu_times(self) -> SimpleNamespace:
        return SimpleNamespace(user=1.0, system=0.5)

    def num_threads(self) -> int:
        return 2

    def memory_info(self) -> SimpleNamespace:
        return SimpleNamespace(rss=60 * MIB, vms=120 * MIB)

    def io_counters(self) -> SimpleNamespace:
        rb, wb, rc, wc = self.io_tuple
        return SimpleNamespace(read_bytes=rb, write_bytes=wb, read_count=rc, write_count=wc)


def test_bug01_io_delta_no_inflation_and_io_bytes_ranking(tmp_path: Path) -> None:
    # 1. Collector outputs 0 delta when cumulative counter stays constant at 1000 across 100 ticks
    proc = _StaticIoProc(500, 1.0, (4096 * 1000, 0, 1000, 0))
    col = ProcessCollector(process_iter_fn=lambda: [proc])
    col.collect_all(1000)  # baseline

    db_path = tmp_path / "io_diff.db"
    with MetricsDatabase(db_path) as db:
        db.initialize()
        for i in range(100):
            ts = 1015 + i * 15
            samples, _ = col.collect_all(ts)
            # Also add a low-ops high-bytes scanner & a high-ops tiny-bytes IPC process
            samples.append(
                _proc_sample(
                    ts, 600, 2.0, "MsMpEng.exe",
                    read_ops=10, write_ops=0, read_bytes=10 * MIB, write_bytes=0,
                )
            )
            samples.append(
                _proc_sample(
                    ts, 700, 3.0, "msedgewebview2.exe",
                    read_ops=100, write_ops=100, read_bytes=100 * 112, write_bytes=100 * 112,
                )
            )
            # Simulate negative/wrap row guard for safety
            if i == 50:
                proc.io_tuple = (100, 0, 5, 0)  # counter dropped -> delta clamped to 0
            db.write_tick_batch(_sys_rec(ts), samples)

    with MetricsDatabase(db_path, read_only=True) as ro_db:
        payload = analyze_window(ro_db, 1000, 1015 + 100 * 15, config=AppConfig(sampling_interval_sec=15))

    by_name_ops = {p.name: p for p in payload.top_10_by_iops}
    assert "idle_io.exe" not in by_name_ops  # 0 delta, not 100,000!
    assert payload.top_10_by_iops[0].name == "msedgewebview2.exe"
    assert payload.top_10_by_iops[0].total_io_ops == 200 * 100
    assert payload.top_10_by_iops[0].avg_iops > 0.0

    # top_10_by_io_bytes surfaces real throughput leader (MsMpEng.exe)
    assert payload.top_10_by_io_bytes[0].name == "MsMpEng.exe"
    assert payload.top_10_by_io_bytes[0].total_io_mb == 1000.0


def test_bug02_bug06_bug13_cross_reboot_sessions_gaps_and_kpis(tmp_path: Path) -> None:
    db_path = tmp_path / "reboot.db"
    t0 = 1_766_700_000
    gap_sec = 9948
    t_after = t0 + 15 + gap_sec

    with MetricsDatabase(db_path) as db:
        db.initialize()
        # Boot session 1 (BATTERY) with PID 4 System
        db.write_tick_batch(
            _sys_rec(t0, boot_time=1000, power_plugged=0, cpu_total_pct=40.0, mem_pct=70.0, sys_drive_free_pct=52.0),
            [_proc_sample(t0, 4, 1001.0, "System", ppid=0, parent_name=None, cpu_pct=120.0, read_ops=100, read_bytes=1 * MIB)],
        )
        db.write_tick_batch(
            _sys_rec(t0 + 15, boot_time=1000, power_plugged=0, cpu_total_pct=30.0, mem_pct=74.0, sys_drive_free_pct=48.0),
            [_proc_sample(t0 + 15, 4, 1001.0, "System", ppid=0, parent_name=None, cpu_pct=60.0, read_ops=50, read_bytes=1 * MIB)],
        )
        # 9,948s gap + reboot (boot_time changed, AC mode) with PID 4 System again
        db.write_tick_batch(
            _sys_rec(t_after, boot_time=20000, power_plugged=1, cpu_total_pct=10.0, mem_pct=40.0, sys_drive_free_pct=55.0, marker_flag="APP_START"),
            [_proc_sample(t_after, 4, 20001.0, "System", ppid=0, parent_name=None, cpu_pct=24.0, read_ops=80, read_bytes=2 * MIB)],
        )
        db.write_tick_batch(
            _sys_rec(t_after + 15, boot_time=20000, power_plugged=1, cpu_total_pct=15.0, mem_pct=42.0, sys_drive_free_pct=54.0),
            [_proc_sample(t_after + 15, 4, 20001.0, "System", ppid=0, parent_name=None, cpu_pct=36.0, read_ops=40, read_bytes=1 * MIB)],
        )

    with MetricsDatabase(db_path, read_only=True) as ro_db:
        payload = analyze_window(ro_db, t0, t_after + 15, config=AppConfig(sampling_interval_sec=15))

    # Gaps & reboot count
    assert payload.analysis_window.reboot_count == 1
    assert payload.analysis_window.wake_gaps == 1
    assert payload.analysis_window.gaps[0].duration_sec == gap_sec
    assert payload.analysis_window.gaps[0].is_reboot is True

    # Both PID 4 System instances preserved separately
    sys_items = [p for p in payload.top_10_by_cpu if p.pid == 4]
    assert len(sys_items) == 2
    assert {p.boot_session_id for p in sys_items} == {1, 2}

    # Min system drive free pct (not last value 54.0!)
    assert payload.executive_kpis.min_sys_drive_free_pct == 48.0
    assert payload.executive_kpis.avg_mem_pct > 0.0
    assert payload.executive_kpis.peak_mem_pct == 74.0

    # Session summaries separated by boot/power
    assert payload.host_profile.power_source == "MIXED"
    assert len(payload.session_summaries) == 2
    assert payload.session_summaries[0].power_source == "BATTERY"
    assert payload.session_summaries[1].power_source == "AC_OR_DESKTOP"


def test_bug03_parent_chain_pid_reuse_and_cycle_guard(tmp_path: Path) -> None:
    db_path = tmp_path / "pid_reuse.db"
    t0 = 1_766_700_000
    with MetricsDatabase(db_path) as db:
        db.initialize()
        db.write_tick_batch(
            _sys_rec(t0, boot_time=500),
            [
                # wininit.exe started at t=100, claims ppid=860
                _proc_sample(t0, 1228, 100.0, "wininit.exe", ppid=860, cpu_pct=50.0),
                # TiWorker.exe reused PID 860 at t=60000 (17h later!), points to svchost 1572
                _proc_sample(t0, 860, 60000.0, "TiWorker.exe", ppid=1572, cpu_pct=20.0),
                # svchost.exe (1572) points back to 860 (synthetic cycle)
                _proc_sample(t0, 1572, 50000.0, "svchost.exe", ppid=860, cpu_pct=15.0),
            ],
        )

    with MetricsDatabase(db_path, read_only=True) as ro_db:
        payload = analyze_window(ro_db, t0, t0)

    by_pid = {p.pid: p for p in payload.top_10_by_cpu}
    # wininit.exe MUST NOT link to TiWorker.exe (started later)
    assert by_pid[1228].parent_chain == ["EXITED_PARENT(860)", "wininit.exe(1228)"]
    # TiWorker.exe links to older svchost.exe, which terminates cleanly without cycling back to 860
    assert by_pid[860].parent_chain == ["svchost.exe(1572)", "TiWorker.exe(860)"]


def test_bug04_rule_c_false_positive_filters_and_positive_detection() -> None:
    # 1. Low baseline (< 100 MB): 0.5 -> 350 MB over 35m -> NO trigger
    eng1 = AnomalyEngine()
    for i in range(36):
        ts = 1000 + i * 60
        res1 = eng1.evaluate(_tick_for_rule_c(ts, 101, "lowbase.exe", 0.5 + i * 10.0))
    assert RULE_C_MEM_LEAK not in res1.active_rules

    # 2. Negative slope: 500 -> 100 -> 360 -> NO trigger if overall OLS slope <= 0
    eng2 = AnomalyEngine()
    vals = [600.0] * 15 + [500.0] * 10 + [100.0] * 5 + [360.0] * 6
    for i, mb in enumerate(vals):
        ts = 1000 + i * 60
        res2 = eng2.evaluate(_tick_for_rule_c(ts, 102, "negslope.exe", mb))
    assert RULE_C_MEM_LEAK not in res2.active_rules

    # 3. Tail drop below 85% of peak: 150 -> 550 MB then dropped to 410 MB (74.5% of peak) -> NO trigger
    eng3 = AnomalyEngine()
    for i in range(21):
        ts = 1000 + i * 60
        res3 = eng3.evaluate(_tick_for_rule_c(ts, 103, "taildrop.exe", 150.0 + i * 20.0))
    for i in range(15):
        ts = 1000 + (21 + i) * 60
        res3 = eng3.evaluate(_tick_for_rule_c(ts, 103, "taildrop.exe", 410.0))
    assert RULE_C_MEM_LEAK not in res3.active_rules

    # 4. Short-lived (< 30 min): 200 -> 600 MB over 9 min -> NO trigger
    eng4 = AnomalyEngine()
    for i in range(10):
        ts = 1000 + i * 60
        res4 = eng4.evaluate(_tick_for_rule_c(ts, 104, "short.exe", 200.0 + i * 44.0))
    assert RULE_C_MEM_LEAK not in res4.active_rules

    # 5. Memory Compression excluded -> NO trigger
    eng5 = AnomalyEngine()
    for i in range(36):
        ts = 1000 + i * 60
        res5 = eng5.evaluate(_tick_for_rule_c(ts, 105, "Memory Compression", 150.0 + i * 12.0))
    assert RULE_C_MEM_LEAK not in res5.active_rules

    # 6. Positive true leak + NO overlapping duplicate event for same PID
    eng6 = AnomalyEngine()
    triggered_events = []
    for i in range(45):
        ts = 1000 + i * 60
        res6 = eng6.evaluate(_tick_for_rule_c(ts, 200, "leaker.exe", 150.0 + i * 10.0))
        triggered_events.extend(res6.new_events)
    assert len(triggered_events) == 1
    ev = triggered_events[0]
    assert ev.rule_triggered == RULE_C_MEM_LEAK
    ev_data = json.loads(ev.evidence_json or "{}")
    assert ev_data["target_process"]["pid"] == 200
    assert ev_data["target_process"]["name"] == "leaker.exe"
    assert ev_data["slope_mb_per_hr"] > 0.0
    assert ev_data["tail_to_peak_ratio"] >= 0.85


def test_bug05_bug07_bug08_bug09_bug14_bug15_bundle_and_migration(tmp_path: Path) -> None:
    # Verify automatic v1.2 -> v1.3 DB migration (missing boot_time column)
    legacy_db_path = tmp_path / "legacy_v12.db"
    conn = sqlite3.connect(str(legacy_db_path))
    conn.execute(
        """
        CREATE TABLE system_metrics (
            timestamp INTEGER PRIMARY KEY,
            cpu_total_pct REAL NOT NULL,
            cpu_per_core_json TEXT NOT NULL,
            cpu_perf_pct REAL,
            power_plugged INTEGER,
            cpu_interrupt_pct REAL,
            cpu_dpc_pct REAL,
            mem_total_bytes INTEGER NOT NULL,
            mem_used_bytes INTEGER NOT NULL,
            mem_pct REAL NOT NULL,
            swap_pct REAL NOT NULL,
            disk_read_bytes INTEGER NOT NULL,
            disk_write_bytes INTEGER NOT NULL,
            disk_busy_pct REAL,
            disk_avg_read_ms REAL,
            disk_avg_write_ms REAL,
            disk_avg_queue_len REAL,
            sys_drive_free_pct REAL,
            net_sent_bytes INTEGER NOT NULL,
            net_recv_bytes INTEGER NOT NULL,
            gpu_total_pct REAL,
            core_max_pct REAL NOT NULL,
            cores_over_90_count INTEGER NOT NULL,
            timer_jitter_ms INTEGER,
            hung_window_detected INTEGER DEFAULT 0,
            marker_flag TEXT DEFAULT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    with MetricsDatabase(legacy_db_path) as db:
        db.initialize()
        cols = [r[1] for r in db.connection.execute("PRAGMA table_info(system_metrics);").fetchall()]
        assert "boot_time" in cols

    # Seed realistic DB with 1 early CRITICAL + 24 INFO events + sensitive user path in CSV/evidence_json
    db_path = tmp_path / "bundle_v13.db"
    start_ts = 1_766_700_000
    secret_path = r"C:\Users\U00621\AppData\Local\Tool\runner.exe"
    with MetricsDatabase(db_path) as db:
        db.initialize()
        for i in range(10):
            ts = start_ts + i * 15
            db.write_tick_batch(
                _sys_rec(ts, boot_time=999),
                [
                    _proc_sample(
                        ts, 900, 10.0, "runner.exe",
                        exe_path=secret_path,
                        cmdline=f"{secret_path} --token abc",
                        username=r"CORP\U00621",
                        cpu_pct=150.0,
                        read_ops=120,
                        write_ops=30,
                        read_bytes=512 * 1024,
                        write_bytes=64 * 1024,
                    )
                ],
            )

        # Early CRITICAL event starting BEFORE window (BUG-05 + BUG-14 + BUG-08 + BUG-15)
        db.insert_anomaly_event(
            AnomalyEventRecord(
                start_time=start_ts - 60,
                end_time=start_ts + 45,
                duration_sec=105,
                severity="CRITICAL",
                rule_triggered="RULE_A_MULTI_CORE",
                evidence_json=json.dumps(
                    {
                        "cores_over_90_count": 4,
                        "top_offenders": [{"pid": 900, "name": "runner.exe", "cpu_pct": 150.0, "exe_path": secret_path}],
                        "top_offenders_by_iops": [],
                    }
                ),
                top_pid=900,
                top_process_name="runner.exe",
                top_cmdline=secret_path,
                root_cause_hint=f"Hot path {secret_path}",
            )
        )
        # 24 later INFO events (without structured target_process in evidence_json)
        for j in range(24):
            db.insert_anomaly_event(
                AnomalyEventRecord(
                    start_time=start_ts + 15,
                    end_time=start_ts + 30 + j,
                    duration_sec=15 + j,
                    severity="INFO",
                    rule_triggered="RULE_C_MEM_LEAK",
                    evidence_json=json.dumps({"rss_delta_mb": 300.0 + j, "note": secret_path}),
                    top_pid=900,
                    top_process_name="runner.exe",
                    root_cause_hint="msedge leak",
                )
            )

    with MetricsDatabase(db_path, read_only=True) as ro_db:
        payload = analyze_window(ro_db, start_ts, start_ts + 9 * 15)
        bundle = export_ai_bundle(ro_db, payload, tmp_path / "ai_out")  # default mask_sensitive=True

    summary = json.loads(bundle.summary_json_path.read_text(encoding="utf-8"))
    # BUG-05: CRITICAL event MUST survive truncation; truncation metadata MUST stay consistent
    # (30k char budget may trim lowest-severity tail events from 20 down to e.g. 19)
    assert summary["anomaly_summary"]["total_incidents_count"] == 25
    included = summary["anomaly_summary"]["included_incidents_count"]
    assert 1 <= included <= 20
    assert included == len(summary["anomaly_incidents"])
    assert summary["anomaly_summary"]["incidents_truncated"] is True
    assert summary["anomaly_incidents"][0]["severity"] == "CRITICAL"

    crit = summary["anomaly_incidents"][0]
    # BUG-14: started_before_window flag
    assert crit["started_before_window"] is True
    # BUG-08: top_offenders_by_iops populated from actual tick data (not empty!)
    assert len(crit["top_offenders_by_iops"]) == 1
    assert crit["top_offenders_by_iops"][0]["total_io_ops"] > 0
    # BUG-15: redundant evidence keys removed
    assert "top_offenders" not in crit["evidence"]
    assert "top_offenders_by_iops" not in crit["evidence"]
    # BUG-09: RULE_C target_process reconstructed from catalog
    info_inc = summary["anomaly_incidents"][1]
    assert info_inc["target_process"]["pid"] == 900
    assert info_inc["target_process"]["name"] == "runner.exe"

    # BUG-07: U00621 MUST NOT appear in JSON OR any raw CSV (even inside evidence_json)
    assert "U00621" not in bundle.summary_json_path.read_text(encoding="utf-8")
    proc_csv_text = bundle.process_csv_path.read_text(encoding="utf-8-sig")
    ev_csv_text = bundle.anomaly_csv_path.read_text(encoding="utf-8-sig")
    assert "U00621" not in proc_csv_text
    assert "U00621" not in ev_csv_text
    assert r"C:\Users\[USER]\AppData" in proc_csv_text

    # Double-backslash JSON path masking sanity check
    assert "U00621" not in (mask_sensitive_text(r"C:\\Users\\U00621\\foo.exe") or "")

    # Verify --no-redact / mask_sensitive=False preserves original values
    with MetricsDatabase(db_path, read_only=True) as ro_db:
        payload_raw = analyze_window(ro_db, start_ts, start_ts + 9 * 15)
        bundle_raw = export_ai_bundle(ro_db, payload_raw, tmp_path / "ai_raw", mask_sensitive=False)
    assert "U00621" in bundle_raw.process_csv_path.read_text(encoding="utf-8-sig")

    # Verify tiny character budget pops from tail (keeping CRITICAL!)
    tight = build_ai_context_summary(payload, max_chars=2500)
    assert tight["anomaly_incidents"][0]["severity"] == "CRITICAL"
    assert tight["anomaly_summary"]["incidents_truncated"] is True
