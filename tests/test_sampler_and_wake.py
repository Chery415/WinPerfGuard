"""Phase 2 tests: process filter, AccessDenied tolerance, deltas, wake & jitter."""

from __future__ import annotations

import os
import sys
import time
from types import SimpleNamespace

import psutil
import pytest

from winperfguard.collector import (
    ProcessCollector,
    SystemSampler,
    filter_samples_for_storage,
    non_negative_delta,
)
from winperfguard.config import AppConfig
from winperfguard.storage import (
    ACCESS_DENIED_SENTINEL,
    ProcessCatalogRecord,
    ProcessMetricRecord,
    ProcessSampleRecord,
)


class _FakeProcess:
    def __init__(
        self,
        pid: int,
        create_time: float,
        name: str,
        *,
        ppid: int = 4,
        exe: str | Exception = r"C:\Apps\app.exe",
        cmdline: list[str] | Exception | None = None,
        username: str | Exception = r"CORP\user",
        cpu_pct: float = 12.5,
        status: str = "running",
        cpu_user: float = 10.0,
        cpu_sys: float = 2.0,
        threads: int = 4,
        rss: int = 30 * 1024 * 1024,
        vms: int = 60 * 1024 * 1024,
        io: tuple[int, int, int, int] | Exception = (1000, 500, 10, 5),
    ) -> None:
        self.pid = pid
        self._create_time = create_time
        self._name = name
        self._ppid = ppid
        self._exe = exe
        self._cmdline = cmdline if cmdline is not None else [name, "--arg"]
        self._username = username
        self.cpu_val = cpu_pct
        self._status = status
        self._cpu_user = cpu_user
        self._cpu_sys = cpu_sys
        self._threads = threads
        self._rss = rss
        self._vms = vms
        self.io_val = io

    def _get(self, val: object) -> object:
        if isinstance(val, Exception):
            raise val
        return val

    def create_time(self) -> float:
        return self._create_time

    def name(self) -> str:
        return self._name

    def ppid(self) -> int:
        return self._ppid

    def exe(self) -> str:
        return self._get(self._exe)  # type: ignore[return-value]

    def cmdline(self) -> list[str]:
        return self._get(self._cmdline)  # type: ignore[return-value]

    def username(self) -> str:
        return self._get(self._username)  # type: ignore[return-value]

    def cpu_percent(self, interval: float | None = None) -> float:
        return self.cpu_val

    def status(self) -> str:
        return self._status

    def cpu_times(self) -> SimpleNamespace:
        return SimpleNamespace(user=self._cpu_user, system=self._cpu_sys)

    def num_threads(self) -> int:
        return self._threads

    def memory_info(self) -> SimpleNamespace:
        return SimpleNamespace(rss=self._rss, vms=self._vms)

    def io_counters(self) -> SimpleNamespace:
        vals = self._get(self.io_val)
        rb, wb, rc, wc = vals  # type: ignore[misc]
        return SimpleNamespace(
            read_bytes=rb, write_bytes=wb, read_count=rc, write_count=wc
        )


class _DummyPdh:
    def __init__(self) -> None:
        self.reset_calls = 0
        self.closed = False

    def collect(self) -> SimpleNamespace:
        return SimpleNamespace(
            cpu_perf_pct=112.0,
            disk_busy_pct=5.0,
            disk_avg_read_ms=1.2,
            disk_avg_write_ms=2.3,
            disk_avg_queue_len=0.25,
        )

    def reset_baseline(self) -> None:
        self.reset_calls += 1

    def close(self) -> None:
        self.closed = True


class _DummyGpu:
    def __init__(self) -> None:
        self.reset_calls = 0
        self.closed = False

    def collect(self, enabled: bool = False) -> SimpleNamespace:
        return SimpleNamespace(
            gpu_total_pct=None if not enabled else 10.0,
            per_pid_gpu_pct={},
            per_pid_shared_mem_bytes={},
            stage2_expanded=False,
        )

    def reset_baseline(self) -> None:
        self.reset_calls += 1

    def close(self) -> None:
        self.closed = True


def test_non_negative_delta_clamping() -> None:
    assert non_negative_delta(None, 10) is None
    assert non_negative_delta(100, None) == 0
    assert non_negative_delta(250, 100) == 150
    # Counter wrap / PID reset must clamp to 0
    assert non_negative_delta(50, 200) == 0


def test_process_collector_access_denied_and_io_wrap() -> None:
    p_ok = _FakeProcess(100, 1.0, "worker.exe", io=(1000, 2000, 10, 20), cpu_pct=55.0)
    p_partial = _FakeProcess(
        200,
        2.0,
        "MsMpEng.exe",
        exe=psutil.AccessDenied(200),
        cmdline=psutil.AccessDenied(200),
        username=r"NT AUTHORITY\SYSTEM",
        io=psutil.AccessDenied(200),
        cpu_pct=10.0,
    )
    p_denied = _FakeProcess(
        300,
        3.0,
        "csrss.exe",
        exe=psutil.AccessDenied(300),
        cmdline=psutil.AccessDenied(300),
        username=psutil.AccessDenied(300),
        cpu_pct=2.0,
    )
    p_gone = _FakeProcess(400, 4.0, "short.exe")

    live = [p_ok, p_partial, p_denied, p_gone]
    col = ProcessCollector(process_iter_fn=lambda: list(live))

    # Tick 1 warms up baselines
    samples1, _ = col.collect_all(1000)
    assert samples1 == []
    assert col.cached_count == 4

    # Simulate IO advance on p_ok and counter wrap on read_count, p_gone exits
    p_ok.io_val = (1500, 2800, 5, 35)
    p_gone._create_time = 4.0
    p_gone.io_val = psutil.NoSuchProcess(400)
    live[:] = [p_ok, p_partial, p_denied]

    samples2, sum_cpu = col.collect_all(1015)
    assert len(samples2) == 3
    assert col.cached_count == 3  # dead process pruned
    assert sum_cpu == 67.0

    by_pid = {s.catalog.pid: s for s in samples2}
    assert by_pid[100].metrics.io_read_bytes == 500
    assert by_pid[100].metrics.io_write_bytes == 800
    assert by_pid[100].metrics.io_read_count == 0  # clamped from 5 - 10
    assert by_pid[100].metrics.io_write_count == 15

    assert by_pid[200].catalog.access_status == "PARTIAL_DENIED"
    assert by_pid[200].catalog.exe_path == ACCESS_DENIED_SENTINEL
    assert by_pid[200].catalog.cmdline == ACCESS_DENIED_SENTINEL
    assert by_pid[200].catalog.username == r"NT AUTHORITY\SYSTEM"
    assert by_pid[200].metrics.io_read_count is None

    assert by_pid[300].catalog.access_status == "DENIED"


def test_filter_samples_for_storage() -> None:
    def _s(pid: int, cpu: float, rss_mb: float, iops: int, gpu: float | None = None) -> ProcessSampleRecord:
        return ProcessSampleRecord(
            catalog=ProcessCatalogRecord(pid=pid, create_time=1.0, name=f"p{pid}.exe"),
            metrics=ProcessMetricRecord(
                timestamp=1000,
                cpu_pct=cpu,
                rss_bytes=int(rss_mb * 1024 * 1024),
                io_read_count=iops,
                io_write_count=0,
                gpu_pct=gpu,
            ),
        )

    samples = [
        _s(1, cpu=0.05, rss_mb=10.0, iops=5),   # idle -> dropped
        _s(2, cpu=0.5, rss_mb=10.0, iops=0),    # active CPU -> kept
        _s(3, cpu=0.0, rss_mb=80.0, iops=0),    # high RSS -> kept
        _s(4, cpu=0.0, rss_mb=10.0, iops=60),   # high IOPS -> kept
        _s(5, cpu=0.0, rss_mb=10.0, iops=0, gpu=15.0),  # GPU -> kept
    ]
    kept = filter_samples_for_storage(samples)
    assert [s.catalog.pid for s in kept] == [2, 3, 4, 5]
    all_kept = filter_samples_for_storage(samples, force_all=True)
    assert len(all_kept) == 5


def test_sampler_desktop_ac_sleep_wake_and_jitter() -> None:
    wall = [1000.0]
    mono = [100.0]
    disk_io = [SimpleNamespace(read_bytes=1000, write_bytes=2000)]
    net_io = [SimpleNamespace(bytes_sent=500, bytes_recv=800)]
    pdh = _DummyPdh()
    gpu = _DummyGpu()
    proc_col = ProcessCollector(process_iter_fn=lambda: [])

    sampler = SystemSampler(
        AppConfig(sampling_interval_sec=15, gpu_monitor_enabled=False),
        pdh_collector=pdh,
        gpu_collector=gpu,
        process_collector=proc_col,
        is_hung_fn=lambda: False,
        wall_clock=lambda: wall[0],
        mono_clock=lambda: mono[0],
        cpu_per_core_fn=lambda: [95.0, 92.0, 91.0, 20.0] + [10.0] * 8,
        cpu_times_pct_fn=lambda: SimpleNamespace(interrupt=0.5, dpc=0.2),
        virtual_mem_fn=lambda: SimpleNamespace(total=32 * 1024**3, used=8 * 1024**3, percent=25.0),
        swap_mem_fn=lambda: SimpleNamespace(percent=1.0),
        disk_io_fn=lambda: disk_io[0],
        net_io_fn=lambda: net_io[0],
        battery_fn=lambda: None,  # Desktop -> must map to power_plugged=1
        disk_usage_fn=lambda _p: SimpleNamespace(percent=60.0),
    )

    # First normal tick
    t1 = sampler.collect_tick(marker_flag="APP_START")
    assert t1.is_wake_reset is False
    assert t1.system.marker_flag == "APP_START"
    assert t1.system.power_plugged == 1
    assert t1.system.cores_over_90_count == 3
    assert t1.system.sys_drive_free_pct == 40.0
    assert t1.system.timer_jitter_ms == 0

    # Normal tick with +2.2s scheduling jitter and counter wrap on disk read
    wall[0] += 17.2
    mono[0] += 17.2
    disk_io[0] = SimpleNamespace(read_bytes=500, write_bytes=5000)
    net_io[0] = SimpleNamespace(bytes_sent=700, bytes_recv=1200)
    t2 = sampler.collect_tick()
    assert t2.is_wake_reset is False
    assert t2.system.timer_jitter_ms == 2200
    assert t2.system.disk_read_bytes == 0  # clamped
    assert t2.system.disk_write_bytes == 3000
    assert t2.system.net_sent_bytes == 200
    assert t2.system.net_recv_bytes == 400

    # Sleep / wake jump (+120s wall, +15s mono)
    wall[0] += 120.0
    mono[0] += 15.0
    t3 = sampler.collect_tick()
    assert t3.is_wake_reset is True
    assert t3.system.marker_flag == "SYSTEM_WAKE"
    assert t3.system.disk_read_bytes == 0
    assert t3.system.disk_write_bytes == 0
    assert t3.all_processes == []
    assert pdh.reset_calls == 1
    assert gpu.reset_calls == 1

    sampler.close()
    assert pdh.closed is True
    assert gpu.closed is True


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only native fast path test")
def test_process_collector_native_windows_fast_tick() -> None:
    col = ProcessCollector()
    samples1, _ = col.collect_all(1000)
    assert samples1 == []
    assert col.cached_count > 10

    time.sleep(0.15)
    t0 = time.perf_counter()
    samples2, _ = col.collect_all(1001)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert len(samples2) > 10
    assert elapsed_ms < 500.0, f"Native fast tick too slow: {elapsed_ms:.1f} ms"

    my_pid = os.getpid()
    mine = [s for s in samples2 if s.catalog.pid == my_pid]
    assert len(mine) == 1
    assert (mine[0].metrics.rss_bytes or 0) > 0
