"""Dual-track 15-second system sampler with sleep/wake calibration."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
import os
import time
from typing import Any

import psutil

from winperfguard.collector.gpu_collector import GpuCollector
from winperfguard.collector.pdh_collector import PdhSystemCollector
from winperfguard.collector.process_filter import (
    ProcessCollector,
    filter_samples_for_storage,
    non_negative_delta,
)
from winperfguard.config import AppConfig
from winperfguard.os_integration import is_foreground_hung
from winperfguard.storage.db import ProcessSampleRecord, SystemMetricRecord

MIB = 1024 * 1024
SYS_DRIVE_REFRESH_SEC = 3600.0


@dataclass
class TickData:
    """Complete result of one 15-second dual-track sampling tick."""

    system: SystemMetricRecord
    all_processes: list[ProcessSampleRecord]
    filtered_processes: list[ProcessSampleRecord]
    is_wake_reset: bool
    logical_cores: int
    unattributed_cpu_pct: float
    disk_throughput_mb_s: float


def _default_system_drive() -> str:
    return os.environ.get("SystemDrive", "C:") + "\\"


class SystemSampler:
    """Coordinates ``psutil``, ``pdh.dll``, optional GPU, and wake detection."""

    def __init__(
        self,
        config: AppConfig,
        *,
        pdh_collector: PdhSystemCollector | Any | None = None,
        gpu_collector: GpuCollector | Any | None = None,
        process_collector: ProcessCollector | Any | None = None,
        is_hung_fn: Callable[[], bool] = is_foreground_hung,
        wall_clock: Callable[[], float] = time.time,
        mono_clock: Callable[[], float] = time.monotonic,
        cpu_per_core_fn: Callable[[], list[float]] | None = None,
        cpu_times_pct_fn: Callable[[], Any] | None = None,
        virtual_mem_fn: Callable[[], Any] | None = None,
        swap_mem_fn: Callable[[], Any] | None = None,
        disk_io_fn: Callable[[], Any] | None = None,
        net_io_fn: Callable[[], Any] | None = None,
        battery_fn: Callable[[], Any] | None = None,
        disk_usage_fn: Callable[[str], Any] | None = None,
        boot_time_fn: Callable[[], float] | None = None,
        system_drive_path: str | None = None,
    ) -> None:
        self.config = config
        self._pdh = (
            pdh_collector if pdh_collector is not None else PdhSystemCollector()
        )
        self._gpu = gpu_collector if gpu_collector is not None else GpuCollector()
        self._procs = (
            process_collector
            if process_collector is not None
            else ProcessCollector()
        )
        self._is_hung_fn = is_hung_fn
        self._wall_clock = wall_clock
        self._mono_clock = mono_clock

        self._cpu_per_core_fn = cpu_per_core_fn or (
            lambda: list(psutil.cpu_percent(interval=None, percpu=True))
        )
        self._cpu_times_pct_fn = cpu_times_pct_fn or (
            lambda: psutil.cpu_times_percent(interval=None)
        )
        self._virtual_mem_fn = virtual_mem_fn or psutil.virtual_memory
        self._swap_mem_fn = swap_mem_fn or psutil.swap_memory
        self._disk_io_fn = disk_io_fn or psutil.disk_io_counters
        self._net_io_fn = net_io_fn or psutil.net_io_counters
        self._battery_fn = battery_fn or psutil.sensors_battery
        self._disk_usage_fn = disk_usage_fn or psutil.disk_usage
        self._boot_time_fn = boot_time_fn or psutil.boot_time
        self._system_drive_path = system_drive_path or _default_system_drive()

        self.logical_cores = max(1, psutil.cpu_count(logical=True) or 1)

        self._prev_wall: float | None = None
        self._prev_mono: float | None = None
        self._prev_disk_read: int | None = None
        self._prev_disk_write: int | None = None
        self._prev_net_sent: int | None = None
        self._prev_net_recv: int | None = None
        self._cached_sys_drive_free_pct: float | None = None
        self._last_sys_drive_check_mono: float | None = None

        self._prime_system_baselines()

    def _safe_disk_io(self) -> tuple[int | None, int | None]:
        try:
            io = self._disk_io_fn()
            if io is None:
                return (None, None)
            return (int(io.read_bytes), int(io.write_bytes))
        except (OSError, AttributeError, RuntimeError):
            return (None, None)

    def _safe_net_io(self) -> tuple[int | None, int | None]:
        try:
            io = self._net_io_fn()
            if io is None:
                return (None, None)
            return (int(io.bytes_sent), int(io.bytes_recv))
        except (OSError, AttributeError, RuntimeError):
            return (None, None)

    def _safe_boot_time(self) -> int | None:
        try:
            return int(self._boot_time_fn())
        except (OSError, ValueError, TypeError, RuntimeError):
            return None

    def warmup_baselines(self) -> None:
        """Warm up system, PDH, and per-process baselines before the first tick."""
        self._prime_system_baselines()
        try:
            self._pdh.collect()
        except Exception:
            pass
        try:
            self._procs.collect_all(0)
        except Exception:
            pass

    def _safe_power_plugged(self) -> int:
        # Desktop systems return None from sensors_battery(); treat as AC power.
        try:
            batt = self._battery_fn()
        except (OSError, NotImplementedError, AttributeError):
            return 1
        if batt is None:
            return 1
        plugged = getattr(batt, "power_plugged", None)
        if plugged is None:
            return 1
        return 1 if plugged else 0

    def _get_sys_drive_free_pct(self, now_mono: float) -> float | None:
        if (
            self._cached_sys_drive_free_pct is not None
            and self._last_sys_drive_check_mono is not None
            and (now_mono - self._last_sys_drive_check_mono)
            < SYS_DRIVE_REFRESH_SEC
        ):
            return self._cached_sys_drive_free_pct
        try:
            usage = self._disk_usage_fn(self._system_drive_path)
            free_pct = max(0.0, min(100.0, 100.0 - float(usage.percent)))
            self._cached_sys_drive_free_pct = free_pct
            self._last_sys_drive_check_mono = now_mono
        except (OSError, AttributeError, ValueError):
            pass
        return self._cached_sys_drive_free_pct

    def _prime_system_baselines(self) -> None:
        try:
            self._cpu_per_core_fn()
        except Exception:
            pass
        try:
            self._cpu_times_pct_fn()
        except Exception:
            pass
        dr, dw = self._safe_disk_io()
        ns, nr = self._safe_net_io()
        self._prev_disk_read = dr
        self._prev_disk_write = dw
        self._prev_net_sent = ns
        self._prev_net_recv = nr

    def _is_wake_or_clock_jump(
        self, wall_gap: float, mono_gap: float
    ) -> bool:
        wake_threshold = max(
            35.0, float(self.config.sampling_interval_sec) * 2.0 + 5.0
        )
        return (
            wall_gap > wake_threshold
            or abs(wall_gap - mono_gap) > 10.0
            or wall_gap < -5.0
        )

    def collect_tick(
        self,
        *,
        marker_flag: str | None = None,
        force_all_processes: bool = False,
    ) -> TickData:
        """Execute one dual-track sampling tick."""
        now_wall = float(self._wall_clock())
        now_mono = float(self._mono_clock())
        tick_ts = int(now_wall)

        if self._prev_wall is not None and self._prev_mono is not None:
            wall_gap = now_wall - self._prev_wall
            mono_gap = now_mono - self._prev_mono
            if self._is_wake_or_clock_jump(wall_gap, mono_gap):
                return self._handle_wake_reset(now_wall, now_mono, tick_ts)
            elapsed_sec = max(1.0, mono_gap)
            timer_jitter_ms = max(
                0,
                int(
                    round(
                        (mono_gap - float(self.config.sampling_interval_sec))
                        * 1000.0
                    )
                ),
            )
        else:
            elapsed_sec = float(self.config.sampling_interval_sec)
            timer_jitter_ms = 0

        self._prev_wall = now_wall
        self._prev_mono = now_mono

        per_core_raw = self._cpu_per_core_fn()
        per_core = [max(0.0, min(100.0, float(c))) for c in per_core_raw]
        if per_core:
            self.logical_cores = len(per_core)
            cpu_total_pct = sum(per_core) / len(per_core)
            core_max_pct = max(per_core)
            cores_over_90 = sum(1 for c in per_core if c >= 90.0)
        else:
            cpu_total_pct = 0.0
            core_max_pct = 0.0
            cores_over_90 = 0

        cpu_interrupt_pct: float | None = None
        cpu_dpc_pct: float | None = None
        try:
            ctp = self._cpu_times_pct_fn()
            intr = getattr(ctp, "interrupt", None)
            dpc = getattr(ctp, "dpc", None)
            if intr is not None:
                cpu_interrupt_pct = max(0.0, float(intr))
            if dpc is not None:
                cpu_dpc_pct = max(0.0, float(dpc))
        except Exception:
            pass

        vmem = self._virtual_mem_fn()
        swap = self._swap_mem_fn()

        dr, dw = self._safe_disk_io()
        disk_read_bytes = non_negative_delta(dr, self._prev_disk_read) or 0
        disk_write_bytes = non_negative_delta(dw, self._prev_disk_write) or 0
        if dr is not None:
            self._prev_disk_read = dr
        if dw is not None:
            self._prev_disk_write = dw

        ns, nr = self._safe_net_io()
        net_sent_bytes = non_negative_delta(ns, self._prev_net_sent) or 0
        net_recv_bytes = non_negative_delta(nr, self._prev_net_recv) or 0
        if ns is not None:
            self._prev_net_sent = ns
        if nr is not None:
            self._prev_net_recv = nr

        pdh_snap = self._pdh.collect()
        gpu_snap = self._gpu.collect(enabled=self.config.gpu_monitor_enabled)

        all_procs, sum_proc_cpu_pct = self._procs.collect_all(
            tick_ts,
            gpu_per_pid=gpu_snap.per_pid_gpu_pct or None,
            gpu_mem_per_pid=gpu_snap.per_pid_shared_mem_bytes or None,
        )
        filtered_procs = filter_samples_for_storage(
            all_procs,
            cpu_threshold_pct=self.config.process_filter_cpu_pct,
            rss_threshold_mb=self.config.process_filter_rss_mb,
            iops_threshold=self.config.process_filter_iops,
            force_all=force_all_processes,
        )

        unattributed_cpu_pct = max(
            0.0, cpu_total_pct - (sum_proc_cpu_pct / max(1, self.logical_cores))
        )
        disk_throughput_mb_s = (
            (disk_read_bytes + disk_write_bytes) / float(MIB) / elapsed_sec
        )

        hung_detected = 1 if self._safe_is_hung() else 0
        sys_record = SystemMetricRecord(
            timestamp=tick_ts,
            cpu_total_pct=round(cpu_total_pct, 2),
            cpu_per_core_json=json.dumps([round(c, 2) for c in per_core]),
            cpu_perf_pct=(
                round(pdh_snap.cpu_perf_pct, 2)
                if pdh_snap.cpu_perf_pct is not None
                else None
            ),
            power_plugged=self._safe_power_plugged(),
            cpu_interrupt_pct=(
                round(cpu_interrupt_pct, 2)
                if cpu_interrupt_pct is not None
                else None
            ),
            cpu_dpc_pct=(
                round(cpu_dpc_pct, 2) if cpu_dpc_pct is not None else None
            ),
            mem_total_bytes=int(vmem.total),
            mem_used_bytes=int(vmem.used),
            mem_pct=round(float(vmem.percent), 2),
            swap_pct=round(float(swap.percent), 2),
            disk_read_bytes=disk_read_bytes,
            disk_write_bytes=disk_write_bytes,
            disk_busy_pct=(
                round(pdh_snap.disk_busy_pct, 2)
                if pdh_snap.disk_busy_pct is not None
                else None
            ),
            disk_avg_read_ms=(
                round(pdh_snap.disk_avg_read_ms, 3)
                if pdh_snap.disk_avg_read_ms is not None
                else None
            ),
            disk_avg_write_ms=(
                round(pdh_snap.disk_avg_write_ms, 3)
                if pdh_snap.disk_avg_write_ms is not None
                else None
            ),
            disk_avg_queue_len=(
                round(pdh_snap.disk_avg_queue_len, 3)
                if pdh_snap.disk_avg_queue_len is not None
                else None
            ),
            sys_drive_free_pct=(
                round(free_pct, 2)
                if (free_pct := self._get_sys_drive_free_pct(now_mono))
                is not None
                else None
            ),
            net_sent_bytes=net_sent_bytes,
            net_recv_bytes=net_recv_bytes,
            gpu_total_pct=(
                round(gpu_snap.gpu_total_pct, 2)
                if gpu_snap.gpu_total_pct is not None
                else None
            ),
            core_max_pct=round(core_max_pct, 2),
            cores_over_90_count=cores_over_90,
            timer_jitter_ms=timer_jitter_ms,
            hung_window_detected=hung_detected,
            marker_flag=marker_flag,
            boot_time=self._safe_boot_time(),
        )

        return TickData(
            system=sys_record,
            all_processes=all_procs,
            filtered_processes=filtered_procs,
            is_wake_reset=False,
            logical_cores=self.logical_cores,
            unattributed_cpu_pct=round(unattributed_cpu_pct, 2),
            disk_throughput_mb_s=round(disk_throughput_mb_s, 3),
        )

    def _safe_is_hung(self) -> bool:
        try:
            return bool(self._is_hung_fn())
        except Exception:
            return False

    def _handle_wake_reset(
        self, now_wall: float, now_mono: float, tick_ts: int
    ) -> TickData:
        self._prev_wall = now_wall
        self._prev_mono = now_mono
        self._prime_system_baselines()
        self._pdh.reset_baseline()
        self._gpu.reset_baseline()
        self._procs.reset_baselines()

        vmem = self._virtual_mem_fn()
        swap = self._swap_mem_fn()
        per_core_zeros = [0.0] * self.logical_cores

        sys_record = SystemMetricRecord(
            timestamp=tick_ts,
            cpu_total_pct=0.0,
            cpu_per_core_json=json.dumps(per_core_zeros),
            cpu_perf_pct=None,
            power_plugged=self._safe_power_plugged(),
            cpu_interrupt_pct=None,
            cpu_dpc_pct=None,
            mem_total_bytes=int(vmem.total),
            mem_used_bytes=int(vmem.used),
            mem_pct=round(float(vmem.percent), 2),
            swap_pct=round(float(swap.percent), 2),
            disk_read_bytes=0,
            disk_write_bytes=0,
            disk_busy_pct=None,
            disk_avg_read_ms=None,
            disk_avg_write_ms=None,
            disk_avg_queue_len=None,
            sys_drive_free_pct=(
                round(free_pct, 2)
                if (free_pct := self._get_sys_drive_free_pct(now_mono))
                is not None
                else None
            ),
            net_sent_bytes=0,
            net_recv_bytes=0,
            gpu_total_pct=None,
            core_max_pct=0.0,
            cores_over_90_count=0,
            timer_jitter_ms=0,
            hung_window_detected=0,
            marker_flag="SYSTEM_WAKE",
            boot_time=self._safe_boot_time(),
        )
        return TickData(
            system=sys_record,
            all_processes=[],
            filtered_processes=[],
            is_wake_reset=True,
            logical_cores=self.logical_cores,
            unattributed_cpu_pct=0.0,
            disk_throughput_mb_s=0.0,
        )

    def close(self) -> None:
        self._pdh.close()
        self._gpu.close()

    def __enter__(self) -> SystemSampler:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
