"""Optional two-stage GPU collector using ``PdhGetFormattedCounterArrayW``.

Rules enforced (WPG-ARCH-001 v1.2):
- Disabled by default (``gpu_monitor_enabled=False``) with zero open handles.
- Stage 1 polls total GPU utilization across ``\\GPU Engine(*)\\Utilization Percentage``.
- Stage 2 expands ONLY when ``gpu_total_pct >= expand_threshold_pct`` (default 85%):
  opens a fresh temporary PDH query, performs a double sample separated by
  ``stage2_interval_sec`` (0.5–1.0 s), parses per-PID GPU utilization and
  ``\\GPU Process Memory(*)\\Shared Usage``, and ALWAYS closes the temporary
  query handle immediately in a ``finally`` block.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
import ctypes
from dataclasses import dataclass, field
import math
import re
import time
from typing import Any

from winperfguard.collector.pdh_collector import (
    ERROR_SUCCESS,
    PDH_FMT_DOUBLE,
    PDH_HCOUNTER,
    PDH_HQUERY,
    load_pdh_dll,
    read_counter_array,
)

COUNTER_GPU_ENGINE_UTIL = r"\GPU Engine(*)\Utilization Percentage"
COUNTER_GPU_SHARED_MEM = r"\GPU Process Memory(*)\Shared Usage"

_PID_RE = re.compile(r"pid_(\d+)", re.IGNORECASE)
_ENGINE_RE = re.compile(
    r"luid_(0x[0-9a-f]+_0x[0-9a-f]+)_phys_(\d+)_eng_(\d+)_engtype_([^_\s]+)",
    re.IGNORECASE,
)


def parse_gpu_instance_pid(instance_name: str) -> int | None:
    """Extract numeric PID from a PDH GPU instance name."""
    match = _PID_RE.search(instance_name)
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def parse_gpu_engine_key(
    instance_name: str,
) -> tuple[str, str, str, str] | None:
    """Extract ``(luid, phys, eng, engtype)`` from a GPU Engine instance name."""
    match = _ENGINE_RE.search(instance_name)
    if not match:
        return None
    return (
        match.group(1).lower(),
        match.group(2),
        match.group(3),
        match.group(4).lower(),
    )


def aggregate_gpu_engine_items(
    items: Sequence[tuple[str, float]],
) -> tuple[float, dict[int, float]]:
    """Aggregate GPU engine utilization into total % and per-PID %.

    Matches Windows Task Manager semantics: sums utilization per physical engine
    (``(luid, phys, eng, engtype)``) and takes the maximum across engines.
    """
    engine_totals: dict[tuple[str, str, str, str], float] = {}
    pid_engine_totals: dict[tuple[int, tuple[str, str, str, str]], float] = {}

    for name, raw_val in items:
        if not math.isfinite(raw_val) or raw_val <= 0.0:
            continue
        engine_key = parse_gpu_engine_key(name)
        if engine_key is None:
            continue
        engine_totals[engine_key] = engine_totals.get(engine_key, 0.0) + raw_val

        pid = parse_gpu_instance_pid(name)
        if pid is not None:
            key = (pid, engine_key)
            pid_engine_totals[key] = pid_engine_totals.get(key, 0.0) + raw_val

    gpu_total_pct = (
        min(100.0, max(engine_totals.values())) if engine_totals else 0.0
    )

    per_pid: dict[int, float] = {}
    for (pid, _eng_key), eng_pct in pid_engine_totals.items():
        capped = min(100.0, eng_pct)
        if capped > per_pid.get(pid, 0.0):
            per_pid[pid] = capped

    return gpu_total_pct, per_pid


def aggregate_gpu_memory_items(
    items: Sequence[tuple[str, float]],
) -> dict[int, int]:
    """Sum positive ``Shared Usage`` bytes per PID."""
    per_pid_bytes: dict[int, int] = {}
    for name, raw_val in items:
        if not math.isfinite(raw_val) or raw_val <= 0.0:
            continue
        pid = parse_gpu_instance_pid(name)
        if pid is None:
            continue
        val_bytes = int(round(raw_val))
        if val_bytes > 0:
            per_pid_bytes[pid] = per_pid_bytes.get(pid, 0) + val_bytes
    return per_pid_bytes


@dataclass
class GpuSnapshot:
    """Single-tick GPU snapshot (empty when disabled)."""

    gpu_total_pct: float | None = None
    per_pid_gpu_pct: dict[int, float] = field(default_factory=dict)
    per_pid_shared_mem_bytes: dict[int, int] = field(default_factory=dict)
    stage2_expanded: bool = False


class GpuCollector:
    """Optional two-stage PDH GPU monitor with strict handle hygiene."""

    def __init__(
        self,
        *,
        expand_threshold_pct: float = 85.0,
        stage2_interval_sec: float = 0.5,
        refresh_interval_ticks: int = 60,
        pdh_dll: Any | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.expand_threshold_pct = float(expand_threshold_pct)
        self.stage2_interval_sec = max(0.05, float(stage2_interval_sec))
        self.refresh_interval_ticks = max(1, int(refresh_interval_ticks))
        self._pdh_override = pdh_dll
        self._pdh: Any | None = None
        self._sleep_fn = sleep_fn

        self._stage1_query = PDH_HQUERY()
        self._stage1_counter = PDH_HCOUNTER()
        self._stage1_warmed = False
        self._stage1_ticks = 0
        self._open_temp_handle_count = 0

    @property
    def stage1_handle_open(self) -> bool:
        return bool(self._stage1_query.value)

    @property
    def open_temp_handle_count(self) -> int:
        return self._open_temp_handle_count

    def _ensure_pdh(self) -> Any | None:
        if self._pdh is not None:
            return self._pdh
        try:
            self._pdh = (
                self._pdh_override
                if self._pdh_override is not None
                else load_pdh_dll()
            )
            return self._pdh
        except OSError:
            return None

    def _open_stage1(self) -> bool:
        pdh = self._ensure_pdh()
        if pdh is None:
            return False

        self.close()
        hq = PDH_HQUERY()
        rc = pdh.PdhOpenQueryW(None, None, ctypes.byref(hq))
        if rc != ERROR_SUCCESS or not hq.value:
            return False

        hc = PDH_HCOUNTER()
        rc = pdh.PdhAddEnglishCounterW(
            hq, COUNTER_GPU_ENGINE_UTIL, None, ctypes.byref(hc)
        )
        if rc != ERROR_SUCCESS or not hc.value:
            pdh.PdhCloseQuery(hq)
            return False

        self._stage1_query = hq
        self._stage1_counter = hc
        self._stage1_ticks = 0
        warm_rc = pdh.PdhCollectQueryData(hq)
        self._stage1_warmed = warm_rc == ERROR_SUCCESS
        return True

    def _collect_stage2(self) -> tuple[dict[int, float], dict[int, int]]:
        pdh = self._ensure_pdh()
        if pdh is None:
            return {}, {}

        temp_hq = PDH_HQUERY()
        rc = pdh.PdhOpenQueryW(None, None, ctypes.byref(temp_hq))
        if rc != ERROR_SUCCESS or not temp_hq.value:
            return {}, {}

        self._open_temp_handle_count += 1
        try:
            hc_util = PDH_HCOUNTER()
            hc_mem = PDH_HCOUNTER()
            rc_util = pdh.PdhAddEnglishCounterW(
                temp_hq, COUNTER_GPU_ENGINE_UTIL, None, ctypes.byref(hc_util)
            )
            rc_mem = pdh.PdhAddEnglishCounterW(
                temp_hq, COUNTER_GPU_SHARED_MEM, None, ctypes.byref(hc_mem)
            )
            if rc_util != ERROR_SUCCESS and rc_mem != ERROR_SUCCESS:
                return {}, {}

            # Double sample with 0.5–1.0 s separation to avoid invalid first sample.
            pdh.PdhCollectQueryData(temp_hq)
            self._sleep_fn(self.stage2_interval_sec)
            rc_collect = pdh.PdhCollectQueryData(temp_hq)
            if rc_collect != ERROR_SUCCESS:
                return {}, {}

            per_pid_gpu: dict[int, float] = {}
            per_pid_mem: dict[int, int] = {}

            if rc_util == ERROR_SUCCESS and hc_util.value:
                util_items = read_counter_array(pdh, hc_util, PDH_FMT_DOUBLE)
                _, per_pid_gpu = aggregate_gpu_engine_items(util_items)

            if rc_mem == ERROR_SUCCESS and hc_mem.value:
                mem_items = read_counter_array(pdh, hc_mem, PDH_FMT_DOUBLE)
                per_pid_mem = aggregate_gpu_memory_items(mem_items)

            return per_pid_gpu, per_pid_mem
        finally:
            try:
                pdh.PdhCloseQuery(temp_hq)
            finally:
                self._open_temp_handle_count = max(
                    0, self._open_temp_handle_count - 1
                )

    def collect(self, enabled: bool = False) -> GpuSnapshot:
        """Collect GPU metrics when ``enabled=True``; release handles otherwise."""
        if not enabled:
            self.close()
            return GpuSnapshot(gpu_total_pct=None)

        pdh = self._ensure_pdh()
        if pdh is None:
            return GpuSnapshot(gpu_total_pct=None)

        # Periodically recreate Stage 1 wildcard query to prevent PID bloat.
        if (
            not self._stage1_query.value
            or self._stage1_ticks >= self.refresh_interval_ticks
        ):
            self._open_stage1()
            return GpuSnapshot(gpu_total_pct=None)

        self._stage1_ticks += 1
        rc = pdh.PdhCollectQueryData(self._stage1_query)
        if rc != ERROR_SUCCESS:
            self.close()
            return GpuSnapshot(gpu_total_pct=None)

        if not self._stage1_warmed:
            self._stage1_warmed = True
            return GpuSnapshot(gpu_total_pct=None)

        util_items = read_counter_array(
            pdh, self._stage1_counter, PDH_FMT_DOUBLE
        )
        gpu_total_pct, _ = aggregate_gpu_engine_items(util_items)

        snap = GpuSnapshot(gpu_total_pct=gpu_total_pct)
        if gpu_total_pct >= self.expand_threshold_pct:
            per_pid_gpu, per_pid_mem = self._collect_stage2()
            snap.per_pid_gpu_pct = per_pid_gpu
            snap.per_pid_shared_mem_bytes = per_pid_mem
            snap.stage2_expanded = True

        return snap

    def reset_baseline(self) -> None:
        if self._pdh is not None and self._stage1_query.value:
            rc = self._pdh.PdhCollectQueryData(self._stage1_query)
            self._stage1_warmed = rc == ERROR_SUCCESS

    def close(self) -> None:
        if self._pdh is not None and self._stage1_query.value:
            try:
                self._pdh.PdhCloseQuery(self._stage1_query)
            except Exception:
                pass
        self._stage1_query = PDH_HQUERY()
        self._stage1_counter = PDH_HCOUNTER()
        self._stage1_warmed = False
        self._stage1_ticks = 0

    def __enter__(self) -> GpuCollector:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
