"""Phase 2 tests: Rules A–G anomaly engine & Windows OS integration."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
from pathlib import Path
import sys
import threading

import pytest

from winperfguard.collector import TickData
from winperfguard.detector import (
    RULE_A_MULTI_CORE,
    RULE_B_SINGLE_PROC,
    RULE_C_MEM_LEAK,
    RULE_D_THROTTLING,
    RULE_E_DISK_LATENCY,
    RULE_F_DPC_ISR,
    RULE_G_GPU_BOTTLENECK,
    AnomalyEngine,
)
from winperfguard.os_integration import (
    WM_ENDSESSION,
    AutoStartManager,
    ShutdownWatcher,
    SingleInstanceMutex,
    create_shortcut_lnk,
    is_foreground_hung,
)
from winperfguard.storage import (
    MetricsDatabase,
    ProcessCatalogRecord,
    ProcessMetricRecord,
    ProcessSampleRecord,
    SystemMetricRecord,
)


def _proc(
    ts: int,
    pid: int,
    name: str,
    *,
    cpu_pct: float = 5.0,
    rss_mb: float = 50.0,
    user: float = 10.0,
    sys_t: float = 1.0,
    iops_r: int = 0,
    iops_w: int = 0,
    gpu_pct: float | None = None,
    gpu_mem: int | None = None,
    create_time: float = 1.0,
) -> ProcessSampleRecord:
    return ProcessSampleRecord(
        catalog=ProcessCatalogRecord(
            pid=pid,
            create_time=create_time,
            ppid=4,
            parent_name="explorer.exe",
            name=name,
            cmdline=f"{name} --run",
            access_status="OK",
        ),
        metrics=ProcessMetricRecord(
            timestamp=ts,
            status="running",
            cpu_pct=cpu_pct,
            cpu_times_user=user,
            cpu_times_sys=sys_t,
            num_threads=8,
            rss_bytes=int(rss_mb * 1024 * 1024),
            vms_bytes=int(rss_mb * 2 * 1024 * 1024),
            io_read_bytes=iops_r * 4096,
            io_write_bytes=iops_w * 4096,
            io_read_count=iops_r,
            io_write_count=iops_w,
            gpu_pct=gpu_pct,
            gpu_shared_mem_bytes=gpu_mem,
        ),
    )


def _tick(
    ts: int,
    *,
    cores: list[float] | None = None,
    cpu_perf_pct: float | None = 110.0,
    power_plugged: int = 1,
    interrupt_pct: float = 0.2,
    dpc_pct: float = 0.2,
    disk_busy_pct: float = 5.0,
    disk_read_ms: float = 1.0,
    disk_write_ms: float = 1.0,
    disk_queue: float = 0.2,
    sys_drive_free_pct: float = 40.0,
    disk_throughput_mb_s: float = 5.0,
    gpu_total_pct: float | None = None,
    timer_jitter_ms: int = 10,
    hung: int = 0,
    procs: list[ProcessSampleRecord] | None = None,
    is_wake: bool = False,
) -> TickData:
    core_list = cores if cores is not None else [10.0] * 12
    total = sum(core_list) / len(core_list)
    over_90 = sum(1 for c in core_list if c >= 90.0)
    sys_rec = SystemMetricRecord(
        timestamp=ts,
        cpu_total_pct=round(total, 2),
        cpu_per_core_json=json.dumps(core_list),
        cpu_perf_pct=cpu_perf_pct,
        power_plugged=power_plugged,
        cpu_interrupt_pct=interrupt_pct,
        cpu_dpc_pct=dpc_pct,
        mem_total_bytes=32 * 1024**3,
        mem_used_bytes=12 * 1024**3,
        mem_pct=37.5,
        swap_pct=0.0,
        disk_read_bytes=0,
        disk_write_bytes=0,
        disk_busy_pct=disk_busy_pct,
        disk_avg_read_ms=disk_read_ms,
        disk_avg_write_ms=disk_write_ms,
        disk_avg_queue_len=disk_queue,
        sys_drive_free_pct=sys_drive_free_pct,
        net_sent_bytes=0,
        net_recv_bytes=0,
        gpu_total_pct=gpu_total_pct,
        core_max_pct=max(core_list),
        cores_over_90_count=over_90,
        timer_jitter_ms=timer_jitter_ms,
        hung_window_detected=hung,
        marker_flag="SYSTEM_WAKE" if is_wake else None,
    )
    return TickData(
        system=sys_rec,
        all_processes=procs or [],
        filtered_processes=procs or [],
        is_wake_reset=is_wake,
        logical_cores=len(core_list),
        unattributed_cpu_pct=1.0,
        disk_throughput_mb_s=disk_throughput_mb_s,
    )


class TestAnomalyRules:
    def test_rule_a_multi_core_and_db_persistence(self, tmp_path: Path) -> None:
        engine = AnomalyEngine()
        hot_cores = [98.0, 96.0, 95.0, 94.0] + [10.0] * 8
        db_path = tmp_path / "rules.db"
        with MetricsDatabase(db_path) as db:
            db.initialize()
            for i in range(4):
                ts = 1000 + i * 15
                res = engine.evaluate(
                    _tick(ts, cores=hot_cores, procs=[_proc(ts, 555, "burn.exe", cpu_pct=360.0)]),
                    db=db,
                )
                if i < 2:
                    assert RULE_A_MULTI_CORE not in res.active_rules
                else:
                    assert RULE_A_MULTI_CORE in res.active_rules

            events = db.query_anomaly_events(0, 2000)
            rule_a_events = [
                e for e in events if e["rule_triggered"] == RULE_A_MULTI_CORE
            ]
            rule_b_events = [
                e for e in events if e["rule_triggered"] == RULE_B_SINGLE_PROC
            ]
            assert len(rule_a_events) == 1
            assert rule_a_events[0]["severity"] == "CRITICAL"
            assert rule_a_events[0]["start_time"] == 1000  # backdated to streak start
            assert rule_a_events[0]["end_time"] == 1045
            assert rule_a_events[0]["duration_sec"] == 45
            assert rule_a_events[0]["top_pid"] == 555
            assert rule_a_events[0]["top_process_name"] == "burn.exe"
            # burn.exe at 360% for 4 ticks also legitimately triggers Rule B
            assert len(rule_b_events) == 1

    def test_wake_resets_streaks_preventing_false_rule_a(self) -> None:
        engine = AnomalyEngine()
        hot = [95.0, 95.0, 95.0] + [5.0] * 9
        assert not engine.evaluate(_tick(1000, cores=hot)).has_active_anomaly
        assert not engine.evaluate(_tick(1015, cores=hot)).has_active_anomaly
        engine.evaluate(_tick(1150, is_wake=True))
        assert not engine.evaluate(_tick(1165, cores=hot)).has_active_anomaly
        assert not engine.evaluate(_tick(1180, cores=hot)).has_active_anomaly
        assert RULE_A_MULTI_CORE in engine.evaluate(_tick(1195, cores=hot)).active_rules

    def test_rule_b_user_vs_sys_bound(self) -> None:
        engine = AnomalyEngine()
        user_ev = []
        sys_ev = []
        for i in range(4):
            ts = 1000 + i * 15
            res = engine.evaluate(
                _tick(
                    ts,
                    procs=[
                        _proc(ts, 11, "compute.exe", cpu_pct=120.0, user=10.0 + i * 9.5, sys_t=1.0 + i * 0.5),
                        _proc(ts, 22, "locky.exe", cpu_pct=110.0, user=10.0 + i * 2.0, sys_t=1.0 + i * 8.0),
                    ],
                )
            )
            for ev in res.new_events:
                if ev.top_pid == 11:
                    user_ev.append(ev)
                elif ev.top_pid == 22:
                    sys_ev.append(ev)
        assert len(user_ev) == 1 and "User" in (user_ev[0].root_cause_hint or "")
        assert len(sys_ev) == 1 and "Sys" in (sys_ev[0].root_cause_hint or "")
        assert RULE_B_SINGLE_PROC in engine.active_rules

    def test_rule_c_memory_leak_and_disk_throughput(self) -> None:
        engine = AnomalyEngine()
        # Memory leak: 150 MB -> 450 MB (+300 MB, +200%) over 35 minutes, steady tail
        all_new = []
        for idx in range(36):
            ts = 1000 + idx * 60
            rss_mb = 150.0 + idx * (300.0 / 35.0)
            res = engine.evaluate(_tick(ts, procs=[_proc(ts, 77, "leaky.exe", rss_mb=rss_mb)]))
            all_new.extend(res.new_events)
        assert RULE_C_MEM_LEAK in res.active_rules
        c_events = [e for e in all_new if e.rule_triggered == RULE_C_MEM_LEAK]
        assert len(c_events) == 1
        c_ev = c_events[0]
        c_evidence = json.loads(c_ev.evidence_json or "{}")
        assert c_evidence["target_process"]["pid"] == 77
        assert c_evidence["target_process"]["name"] == "leaky.exe"
        assert c_evidence["slope_mb_per_hr"] > 0.0

        # Disk throughput > 150 MB/s for 3 consecutive ticks
        engine2 = AnomalyEngine()
        assert RULE_C_MEM_LEAK not in engine2.evaluate(_tick(1000, disk_throughput_mb_s=200.0)).active_rules
        assert RULE_C_MEM_LEAK not in engine2.evaluate(_tick(1015, disk_throughput_mb_s=180.0)).active_rules
        assert RULE_C_MEM_LEAK in engine2.evaluate(_tick(1030, disk_throughput_mb_s=210.0)).active_rules

    def test_rule_d_throttling_ac_vs_battery(self) -> None:
        eng_bat = AnomalyEngine()
        for i in range(3):
            res = eng_bat.evaluate(
                _tick(1000 + i * 15, cores=[25.0] * 12, cpu_perf_pct=38.0, power_plugged=0)
            )
        assert RULE_D_THROTTLING not in res.active_rules

        eng_ac = AnomalyEngine()
        for i in range(3):
            res = eng_ac.evaluate(
                _tick(1000 + i * 15, cores=[25.0] * 12, cpu_perf_pct=38.0, power_plugged=1)
            )
        assert RULE_D_THROTTLING in res.active_rules
        assert res.new_events[0].severity == "WARNING"

    def test_rule_e_disk_latency_iops_and_low_space(self) -> None:
        engine = AnomalyEngine()
        procs = [_proc(1000, 9412, "SearchIndexer.exe", iops_r=1500, iops_w=500)]
        for i in range(3):
            ts = 1000 + i * 15
            res = engine.evaluate(
                _tick(
                    ts,
                    disk_busy_pct=70.0,
                    disk_read_ms=82.1,
                    disk_queue=4.6,
                    disk_throughput_mb_s=14.2,
                    procs=[_proc(ts, 9412, "SearchIndexer.exe", iops_r=1500, iops_w=500)],
                )
            )
        assert RULE_E_DISK_LATENCY in res.active_rules
        ev = res.new_events[0]
        assert ev.top_pid == 9412
        evidence = json.loads(ev.evidence_json or "{}")
        assert evidence["avg_read_ms"] == 82.1
        assert evidence["avg_queue_len"] == 4.6
        assert evidence["top_offenders_by_iops"][0]["iops_delta"] == 2000

        # Low disk space < 10% triggers CRITICAL immediately
        eng_space = AnomalyEngine()
        res_space = eng_space.evaluate(_tick(2000, sys_drive_free_pct=8.5))
        assert RULE_E_DISK_LATENCY in res_space.active_rules
        assert res_space.new_events[0].severity == "CRITICAL"

    def test_rule_f_dpc_isr_and_hung_jitter(self) -> None:
        eng_dpc = AnomalyEngine()
        for i in range(3):
            res = eng_dpc.evaluate(
                _tick(1000 + i * 15, interrupt_pct=6.5, dpc_pct=5.5)
            )
        assert RULE_F_DPC_ISR in res.active_rules

        eng_hung = AnomalyEngine()
        assert RULE_F_DPC_ISR not in eng_hung.evaluate(_tick(1000, hung=1)).active_rules
        assert RULE_F_DPC_ISR in eng_hung.evaluate(_tick(1015, timer_jitter_ms=1800)).active_rules

    def test_rule_g_gpu_optional(self) -> None:
        eng_off = AnomalyEngine()
        for i in range(3):
            res = eng_off.evaluate(_tick(1000 + i * 15, gpu_total_pct=None))
        assert RULE_G_GPU_BOTTLENECK not in res.active_rules

        eng_on = AnomalyEngine()
        for i in range(3):
            ts = 1000 + i * 15
            res = eng_on.evaluate(
                _tick(
                    ts,
                    gpu_total_pct=92.0,
                    procs=[_proc(ts, 808, "Teams.exe", gpu_pct=78.0, gpu_mem=128 * 1024**2)],
                )
            )
        assert RULE_G_GPU_BOTTLENECK in res.active_rules
        assert res.new_events[0].top_pid == 808


class TestOsIntegration:
    def test_autostart_three_tier_fallback(self, tmp_path: Path) -> None:
        calls: list[str] = []

        def fail_hkcu(_cmd: str) -> None:
            calls.append("hkcu")
            raise PermissionError("GPO blocked")

        def fail_lnk(_p: Path, _exe: str, _args: str) -> None:
            calls.append("lnk")
            raise OSError("Startup blocked")

        def ok_task(_cmd: str) -> None:
            calls.append("task")

        mgr = AutoStartManager(
            lnk_path=tmp_path / "WinPerfGuard.lnk",
            enable_hkcu_fn=fail_hkcu,
            enable_lnk_fn=fail_lnk,
            enable_task_fn=ok_task,
        )
        res = mgr.enable(tmp_path / "WinPerfGuard.exe")
        assert calls == ["hkcu", "lnk", "task"]
        assert res.enabled is True
        assert res.method == "TASK_SCHEDULER"

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-only test")
    def test_single_instance_mutex(self) -> None:
        name = f"Local\\WinPerfGuard_Test_{threading.get_ident()}"
        m1 = SingleInstanceMutex(name=name)
        m2 = SingleInstanceMutex(name=name)
        try:
            assert m1.acquire() is True
            assert m2.acquire() is False
        finally:
            m2.release()
            m1.release()
        # After release, re-acquire must succeed
        m3 = SingleInstanceMutex(name=name)
        try:
            assert m3.acquire() is True
        finally:
            m3.release()

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-only test")
    def test_is_foreground_hung_returns_bool(self) -> None:
        assert isinstance(is_foreground_hung(), bool)

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-only test")
    def test_create_shortcut_lnk(self, tmp_path: Path) -> None:
        lnk = create_shortcut_lnk(
            tmp_path / "Test.lnk",
            r"C:\Windows\notepad.exe",
            arguments="--daemon",
        )
        assert lnk.exists()
        assert lnk.stat().st_size > 0

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-only test")
    def test_shutdown_watcher_triggers_callback(self, tmp_path: Path) -> None:
        db_path = tmp_path / "shutdown.db"
        called = threading.Event()
        with MetricsDatabase(db_path) as db:
            db.initialize()

            def on_shutdown() -> None:
                db.wal_checkpoint("TRUNCATE")
                called.set()

            watcher = ShutdownWatcher(on_shutdown, message_only=True)
            assert watcher.start(timeout=3.0) is True
            assert watcher.hwnd is not None
            try:
                user32 = ctypes.WinDLL("user32", use_last_error=True)
                user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
                user32.PostMessageW.restype = wt.BOOL
                user32.PostMessageW(watcher.hwnd, WM_ENDSESSION, 1, 0)
                assert called.wait(timeout=3.0) is True
                assert watcher.shutdown_invoked is True
            finally:
                watcher.stop(timeout=3.0)
