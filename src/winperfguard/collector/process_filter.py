"""Per-field fault-tolerant process collector with ``(pid, create_time)`` cache.

On live Windows, uses a single ``ntdll.NtQuerySystemInformation(5)`` snapshot
per tick (typically ~7 ms for 350+ processes) instead of per-process ``psutil``
polling (~11,000 ms on Standard User Windows 11). Static fields (``exe``,
``cmdline``, ``username``) are queried once per unique ``(pid, create_time)``
with independent per-field ``AccessDenied`` guards.

When ``process_iter_fn`` is injected (e.g. unit tests) or on non-Windows hosts,
falls back cleanly to the ``psutil.process_iter`` code path.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
import ctypes
import ctypes.wintypes as wt
from dataclasses import dataclass
import sys
import time
from typing import Any

import psutil

from winperfguard.storage.db import (
    ACCESS_DENIED_SENTINEL,
    ProcessCatalogRecord,
    ProcessMetricRecord,
    ProcessSampleRecord,
)

MIB = 1024 * 1024
_SYSTEM_PROCESS_INFORMATION_CLASS = 5
_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
_FILETIME_UNIX_EPOCH_100NS = 116444736000000000


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wt.USHORT),
        ("MaximumLength", wt.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class _SYSTEM_PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("NextEntryOffset", wt.ULONG),
        ("NumberOfThreads", wt.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_longlong),
        ("HardFaultCount", wt.ULONG),
        ("NumberOfThreadsHighWatermark", wt.ULONG),
        ("CycleTime", ctypes.c_ulonglong),
        ("CreateTime", ctypes.c_longlong),
        ("UserTime", ctypes.c_longlong),
        ("KernelTime", ctypes.c_longlong),
        ("ImageName", _UNICODE_STRING),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
        ("HandleCount", wt.ULONG),
        ("SessionId", wt.ULONG),
        ("UniqueProcessKey", ctypes.c_size_t),
        ("PeakVirtualSize", ctypes.c_size_t),
        ("VirtualSize", ctypes.c_size_t),
        ("PageFaultCount", wt.ULONG),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivatePageCount", ctypes.c_size_t),
        ("ReadOperationCount", ctypes.c_longlong),
        ("WriteOperationCount", ctypes.c_longlong),
        ("OtherOperationCount", ctypes.c_longlong),
        ("ReadTransferCount", ctypes.c_longlong),
        ("WriteTransferCount", ctypes.c_longlong),
        ("OtherTransferCount", ctypes.c_longlong),
    ]


@dataclass(frozen=True)
class _NativeProcInfo:
    pid: int
    ppid: int
    name: str
    create_time: float
    num_threads: int
    cpu_user: float
    cpu_sys: float
    rss_bytes: int
    vms_bytes: int
    io_read_bytes: int
    io_write_bytes: int
    io_read_count: int
    io_write_count: int
    status: str


_NTDLL_CACHE: Any | None = None


def _get_ntdll() -> Any:
    global _NTDLL_CACHE
    if _NTDLL_CACHE is None:
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtQuerySystemInformation.argtypes = [
            wt.ULONG,
            ctypes.c_void_p,
            wt.ULONG,
            ctypes.POINTER(wt.ULONG),
        ]
        ntdll.NtQuerySystemInformation.restype = ctypes.c_long
        _NTDLL_CACHE = ntdll
    return _NTDLL_CACHE


def _query_windows_processes(
    initial_buf_size: int = 1024 * 1024,
    max_retries: int = 6,
) -> list[_NativeProcInfo]:
    """Snapshot all live Windows processes via one ``NtQuerySystemInformation(5)`` call."""
    ntdll = _get_ntdll()
    buf_size = initial_buf_size
    ret_len = wt.ULONG(0)
    buf = None

    for _ in range(max_retries):
        buf = (ctypes.c_ubyte * buf_size)()
        status = ntdll.NtQuerySystemInformation(
            _SYSTEM_PROCESS_INFORMATION_CLASS,
            buf,
            buf_size,
            ctypes.byref(ret_len),
        )
        if status == 0:
            break
        if (status & 0xFFFFFFFF) == _STATUS_INFO_LENGTH_MISMATCH:
            buf_size = max(buf_size * 2, int(ret_len.value) + 65536)
            continue
        raise OSError(
            f"NtQuerySystemInformation(5) failed: 0x{status & 0xFFFFFFFF:08X}"
        )
    else:
        raise OSError("NtQuerySystemInformation(5) exceeded buffer retry limit.")

    assert buf is not None
    base_addr = ctypes.addressof(buf)
    offset = 0
    results: list[_NativeProcInfo] = []

    while True:
        spi = _SYSTEM_PROCESS_INFORMATION.from_address(base_addr + offset)
        pid = int(spi.UniqueProcessId or 0)
        if pid != 0:
            ppid = int(spi.InheritedFromUniqueProcessId or 0)
            name = ""
            if spi.ImageName.Buffer and spi.ImageName.Length:
                name = ctypes.wstring_at(
                    spi.ImageName.Buffer, spi.ImageName.Length // 2
                )
            raw_ct = int(spi.CreateTime)
            create_time = (
                (raw_ct - _FILETIME_UNIX_EPOCH_100NS) / 1e7
                if raw_ct > _FILETIME_UNIX_EPOCH_100NS
                else 0.0
            )
            results.append(
                _NativeProcInfo(
                    pid=pid,
                    ppid=ppid,
                    name=name,
                    create_time=create_time,
                    num_threads=int(spi.NumberOfThreads),
                    cpu_user=float(spi.UserTime) / 1e7,
                    cpu_sys=float(spi.KernelTime) / 1e7,
                    rss_bytes=int(spi.WorkingSetSize),
                    vms_bytes=int(spi.PagefileUsage),
                    io_read_bytes=max(0, int(spi.ReadTransferCount)),
                    io_write_bytes=max(0, int(spi.WriteTransferCount)),
                    io_read_count=max(0, int(spi.ReadOperationCount)),
                    io_write_count=max(0, int(spi.WriteOperationCount)),
                    status="running" if spi.NumberOfThreads > 0 else "stopped",
                )
            )
        if spi.NextEntryOffset == 0:
            break
        offset += spi.NextEntryOffset

    return results


def non_negative_delta(curr: int | None, prev: int | None) -> int | None:
    """Compute a clamped counter delta ``max(0, curr - prev)``.

    Protects against PID reuse, counter wraparound, and post-wake resets.
    """
    if curr is None:
        return None
    if prev is None:
        return 0
    return max(0, int(curr) - int(prev))


@dataclass
class CachedProcess:
    """Cached process state keyed by ``(pid, create_time)``."""

    proc: Any
    pid: int
    create_time: float
    catalog: ProcessCatalogRecord
    prev_io_read_bytes: int | None = None
    prev_io_write_bytes: int | None = None
    prev_io_read_count: int | None = None
    prev_io_write_count: int | None = None
    prev_cpu_user: float | None = None
    prev_cpu_sys: float | None = None
    prev_mono: float | None = None
    warmed_up: bool = False


def _read_io_counters(
    proc: Any,
) -> tuple[int | None, int | None, int | None, int | None]:
    try:
        io = proc.io_counters()
        if io is None:
            return (None, None, None, None)
        return (
            getattr(io, "read_bytes", None),
            getattr(io, "write_bytes", None),
            getattr(io, "read_count", None),
            getattr(io, "write_count", None),
        )
    except (psutil.AccessDenied, AttributeError, NotImplementedError, OSError):
        return (None, None, None, None)


def _read_static_field(
    getter: Callable[[], Any],
    *,
    join_list: bool = False,
) -> tuple[str | None, bool]:
    """Read one static process field, returning ``(value, was_denied)``."""
    try:
        val = getter()
    except psutil.AccessDenied:
        return (ACCESS_DENIED_SENTINEL, True)
    except (OSError, ValueError):
        return (None, False)

    if val is None:
        return (None, False)
    if join_list and isinstance(val, (list, tuple)):
        text = " ".join(str(part) for part in val).strip()
        return (text or None, False)
    text = str(val).strip()
    return (text or None, False)


def _read_static_metadata(
    proc: Any,
) -> tuple[str | None, str | None, str | None, str]:
    exe_path, exe_denied = _read_static_field(proc.exe)
    cmdline, cmd_denied = _read_static_field(proc.cmdline, join_list=True)
    username, user_denied = _read_static_field(proc.username)

    denied_count = int(exe_denied) + int(cmd_denied) + int(user_denied)
    if denied_count == 0:
        access_status = "OK"
    elif denied_count == 3:
        access_status = "DENIED"
    else:
        access_status = "PARTIAL_DENIED"
    return exe_path, cmdline, username, access_status


def filter_samples_for_storage(
    samples: Sequence[ProcessSampleRecord],
    *,
    cpu_threshold_pct: float = 0.1,
    rss_threshold_mb: float = 50.0,
    iops_threshold: int = 50,
    force_all: bool = False,
) -> list[ProcessSampleRecord]:
    """Keep active/heavy/IOPS/GPU processes (or all during anomaly windows)."""
    if force_all:
        return list(samples)

    rss_limit_bytes = rss_threshold_mb * MIB
    kept: list[ProcessSampleRecord] = []
    for sample in samples:
        m = sample.metrics
        iops_total = (m.io_read_count or 0) + (m.io_write_count or 0)
        if (
            m.cpu_pct > cpu_threshold_pct
            or (m.rss_bytes or 0) > rss_limit_bytes
            or iops_total > iops_threshold
            or (m.gpu_pct is not None and m.gpu_pct > 0.0)
        ):
            kept.append(sample)
    return kept


class ProcessCollector:
    """Collects per-process CPU%, memory, IOPS deltas, and static metadata."""

    def __init__(
        self,
        process_iter_fn: Callable[[], Iterable[Any]] | None = None,
    ) -> None:
        self._use_native_windows = (
            process_iter_fn is None and sys.platform == "win32"
        )
        self._process_iter_fn = (
            process_iter_fn
            if process_iter_fn is not None
            else psutil.process_iter
        )
        self._logical_cores = max(1, psutil.cpu_count(logical=True) or 1)
        self._cache: dict[tuple[int, float], CachedProcess] = {}

    @property
    def cached_count(self) -> int:
        return len(self._cache)

    def _build_cached_entry(
        self,
        proc: Any,
        pid: int,
        create_time: float,
        name: str,
        ppid: int | None,
        parent_name: str | None,
    ) -> CachedProcess | None:
        try:
            exe_path, cmdline, username, access_status = _read_static_metadata(
                proc
            )
            # Prime zero-blocking CPU% baseline for next tick.
            try:
                proc.cpu_percent(None)
            except psutil.AccessDenied:
                if access_status == "OK":
                    access_status = "PARTIAL_DENIED"

            io_rb, io_wb, io_rc, io_wc = _read_io_counters(proc)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return None

        catalog = ProcessCatalogRecord(
            pid=pid,
            create_time=create_time,
            ppid=ppid,
            parent_name=parent_name,
            name=name,
            exe_path=exe_path,
            cmdline=cmdline,
            username=username,
            access_status=access_status,
        )
        return CachedProcess(
            proc=proc,
            pid=pid,
            create_time=create_time,
            catalog=catalog,
            prev_io_read_bytes=io_rb,
            prev_io_write_bytes=io_wb,
            prev_io_read_count=io_rc,
            prev_io_write_count=io_wc,
            warmed_up=False,
        )

    def _collect_all_native_windows(
        self,
        tick_ts: int,
        *,
        gpu_per_pid: dict[int, float] | None = None,
        gpu_mem_per_pid: dict[int, int] | None = None,
    ) -> tuple[list[ProcessSampleRecord], float]:
        now_mono = time.monotonic()
        infos = _query_windows_processes()
        pid_to_info: dict[int, tuple[str, float]] = {
            info.pid: (info.name, info.create_time)
            for info in infos
            if info.name
        }

        live_keys: set[tuple[int, float]] = set()
        samples: list[ProcessSampleRecord] = []
        sum_proc_cpu_pct = 0.0
        max_cpu_pct = float(self._logical_cores * 100)

        for info in infos:
            key = (info.pid, info.create_time)
            live_keys.add(key)
            parent_name: str | None = None
            if info.ppid:
                pinfo = pid_to_info.get(info.ppid)
                if pinfo is not None:
                    p_name, p_ct = pinfo
                    if p_ct == 0.0 or info.create_time == 0.0 or p_ct <= info.create_time:
                        parent_name = p_name

            cached = self._cache.get(key)
            if cached is None:
                # Query static fields ONCE per unique (pid, create_time).
                exe_path: str | None = None
                cmdline: str | None = None
                username: str | None = None
                access_status = "DENIED"
                try:
                    proc = psutil.Process(info.pid)
                    exe_path, cmdline, username, access_status = (
                        _read_static_metadata(proc)
                    )
                except (psutil.NoSuchProcess, psutil.ZombieProcess):
                    live_keys.discard(key)
                    continue
                except psutil.AccessDenied:
                    exe_path = ACCESS_DENIED_SENTINEL
                    cmdline = ACCESS_DENIED_SENTINEL
                    username = ACCESS_DENIED_SENTINEL
                    access_status = "DENIED"

                catalog = ProcessCatalogRecord(
                    pid=info.pid,
                    create_time=info.create_time,
                    ppid=info.ppid,
                    parent_name=parent_name,
                    name=info.name,
                    exe_path=exe_path,
                    cmdline=cmdline,
                    username=username,
                    access_status=access_status,
                )
                self._cache[key] = CachedProcess(
                    proc=None,
                    pid=info.pid,
                    create_time=info.create_time,
                    catalog=catalog,
                    prev_io_read_bytes=info.io_read_bytes,
                    prev_io_write_bytes=info.io_write_bytes,
                    prev_io_read_count=info.io_read_count,
                    prev_io_write_count=info.io_write_count,
                    prev_cpu_user=info.cpu_user,
                    prev_cpu_sys=info.cpu_sys,
                    prev_mono=now_mono,
                    warmed_up=True,
                )
                # First observation only establishes baseline.
                continue

            if cached.catalog.parent_name is None and parent_name is not None:
                cached.catalog.parent_name = parent_name
            if not cached.catalog.name and info.name:
                cached.catalog.name = info.name

            elapsed_mono = (
                max(0.001, now_mono - cached.prev_mono)
                if cached.prev_mono is not None
                else 1.0
            )
            if (
                cached.prev_cpu_user is not None
                and cached.prev_cpu_sys is not None
            ):
                delta_cpu = max(
                    0.0,
                    (info.cpu_user - cached.prev_cpu_user)
                    + (info.cpu_sys - cached.prev_cpu_sys),
                )
                cpu_pct = min(max_cpu_pct, (delta_cpu / elapsed_mono) * 100.0)
            else:
                cpu_pct = 0.0

            d_rb = non_negative_delta(info.io_read_bytes, cached.prev_io_read_bytes)
            d_wb = non_negative_delta(info.io_write_bytes, cached.prev_io_write_bytes)
            d_rc = non_negative_delta(info.io_read_count, cached.prev_io_read_count)
            d_wc = non_negative_delta(info.io_write_count, cached.prev_io_write_count)

            cached.prev_cpu_user = info.cpu_user
            cached.prev_cpu_sys = info.cpu_sys
            cached.prev_mono = now_mono
            cached.prev_io_read_bytes = info.io_read_bytes
            cached.prev_io_write_bytes = info.io_write_bytes
            cached.prev_io_read_count = info.io_read_count
            cached.prev_io_write_count = info.io_write_count

            gpu_pct = (
                gpu_per_pid.get(info.pid) if gpu_per_pid is not None else None
            )
            gpu_mem = (
                gpu_mem_per_pid.get(info.pid)
                if gpu_mem_per_pid is not None
                else None
            )

            sum_proc_cpu_pct += cpu_pct
            samples.append(
                ProcessSampleRecord(
                    catalog=cached.catalog,
                    metrics=ProcessMetricRecord(
                        timestamp=tick_ts,
                        status=info.status,
                        cpu_pct=round(cpu_pct, 2),
                        cpu_times_user=round(info.cpu_user, 4),
                        cpu_times_sys=round(info.cpu_sys, 4),
                        num_threads=info.num_threads,
                        rss_bytes=info.rss_bytes,
                        vms_bytes=info.vms_bytes,
                        io_read_bytes=d_rb,
                        io_write_bytes=d_wb,
                        io_read_count=d_rc,
                        io_write_count=d_wc,
                        gpu_pct=gpu_pct,
                        gpu_shared_mem_bytes=gpu_mem,
                    ),
                )
            )

        for stale in set(self._cache.keys()) - live_keys:
            self._cache.pop(stale, None)

        return samples, sum_proc_cpu_pct

    def collect_all(
        self,
        tick_ts: int,
        *,
        gpu_per_pid: dict[int, float] | None = None,
        gpu_mem_per_pid: dict[int, int] | None = None,
    ) -> tuple[list[ProcessSampleRecord], float]:
        """Snapshot all readable live processes.

        Returns ``(samples, sum_process_cpu_pct)`` where ``cpu_pct`` uses
        single-core basis (12 logical cores theoretical max ``1200.0``).
        """
        if self._use_native_windows:
            return self._collect_all_native_windows(
                tick_ts,
                gpu_per_pid=gpu_per_pid,
                gpu_mem_per_pid=gpu_mem_per_pid,
            )

        discovered: list[tuple[Any, int, float, str, int | None]] = []
        pid_to_info: dict[int, tuple[str, float]] = {}

        for proc in self._process_iter_fn():
            try:
                pid = int(proc.pid)
                if pid == 0:
                    continue
                create_time = float(proc.create_time())
                name = str(proc.name() or "")
                try:
                    ppid = int(proc.ppid())
                except (psutil.AccessDenied, TypeError, ValueError):
                    ppid = None
            except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
                continue
            discovered.append((proc, pid, create_time, name, ppid))
            if name:
                pid_to_info[pid] = (name, create_time)

        live_keys: set[tuple[int, float]] = set()
        samples: list[ProcessSampleRecord] = []
        sum_proc_cpu_pct = 0.0

        for proc, pid, create_time, name, ppid in discovered:
            key = (pid, create_time)
            live_keys.add(key)
            parent_name: str | None = None
            if ppid is not None:
                pinfo = pid_to_info.get(ppid)
                if pinfo is not None:
                    p_name, p_ct = pinfo
                    if p_ct == 0.0 or create_time == 0.0 or p_ct <= create_time:
                        parent_name = p_name

            cached = self._cache.get(key)
            if cached is None:
                created = self._build_cached_entry(
                    proc, pid, create_time, name, ppid, parent_name
                )
                if created is None:
                    live_keys.discard(key)
                    continue
                self._cache[key] = created
                created.warmed_up = True
                continue

            if cached.catalog.parent_name is None and parent_name is not None:
                cached.catalog.parent_name = parent_name
            if not cached.catalog.name and name:
                cached.catalog.name = name

            try:
                try:
                    cpu_pct = float(cached.proc.cpu_percent(None))
                except psutil.AccessDenied:
                    cpu_pct = 0.0
                if cpu_pct < 0.0:
                    cpu_pct = 0.0

                try:
                    status = str(cached.proc.status())
                except (psutil.AccessDenied, OSError):
                    status = None

                cpu_user: float | None = None
                cpu_sys: float | None = None
                try:
                    times = cached.proc.cpu_times()
                    cpu_user = float(times.user)
                    cpu_sys = float(times.system)
                except (psutil.AccessDenied, AttributeError, OSError):
                    pass

                try:
                    num_threads = int(cached.proc.num_threads())
                except (psutil.AccessDenied, OSError):
                    num_threads = None

                rss_bytes: int | None = None
                vms_bytes: int | None = None
                try:
                    mem = cached.proc.memory_info()
                    rss_bytes = int(mem.rss)
                    vms_bytes = int(mem.vms)
                except (psutil.AccessDenied, AttributeError, OSError):
                    pass

                io_rb, io_wb, io_rc, io_wc = _read_io_counters(cached.proc)
                d_rb = non_negative_delta(io_rb, cached.prev_io_read_bytes)
                d_wb = non_negative_delta(io_wb, cached.prev_io_write_bytes)
                d_rc = non_negative_delta(io_rc, cached.prev_io_read_count)
                d_wc = non_negative_delta(io_wc, cached.prev_io_write_count)
                if io_rb is not None:
                    cached.prev_io_read_bytes = io_rb
                if io_wb is not None:
                    cached.prev_io_write_bytes = io_wb
                if io_rc is not None:
                    cached.prev_io_read_count = io_rc
                if io_wc is not None:
                    cached.prev_io_write_count = io_wc
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                live_keys.discard(key)
                self._cache.pop(key, None)
                continue

            gpu_pct = gpu_per_pid.get(pid) if gpu_per_pid is not None else None
            gpu_mem = (
                gpu_mem_per_pid.get(pid) if gpu_mem_per_pid is not None else None
            )

            sum_proc_cpu_pct += cpu_pct
            samples.append(
                ProcessSampleRecord(
                    catalog=cached.catalog,
                    metrics=ProcessMetricRecord(
                        timestamp=tick_ts,
                        status=status,
                        cpu_pct=cpu_pct,
                        cpu_times_user=cpu_user,
                        cpu_times_sys=cpu_sys,
                        num_threads=num_threads,
                        rss_bytes=rss_bytes,
                        vms_bytes=vms_bytes,
                        io_read_bytes=d_rb,
                        io_write_bytes=d_wb,
                        io_read_count=d_rc,
                        io_write_count=d_wc,
                        gpu_pct=gpu_pct,
                        gpu_shared_mem_bytes=gpu_mem,
                    ),
                )
            )

        stale_keys = set(self._cache.keys()) - live_keys
        for stale in stale_keys:
            self._cache.pop(stale, None)

        return samples, sum_proc_cpu_pct

    def reset_baselines(self) -> None:
        """Re-prime CPU% and IO counters for cached processes (post-wake)."""
        if self._use_native_windows:
            now_mono = time.monotonic()
            by_key = {
                (info.pid, info.create_time): info
                for info in _query_windows_processes()
            }
            for key in list(self._cache.keys()):
                info = by_key.get(key)
                if info is None:
                    self._cache.pop(key, None)
                    continue
                cached = self._cache[key]
                cached.prev_cpu_user = info.cpu_user
                cached.prev_cpu_sys = info.cpu_sys
                cached.prev_mono = now_mono
                cached.prev_io_read_bytes = info.io_read_bytes
                cached.prev_io_write_bytes = info.io_write_bytes
                cached.prev_io_read_count = info.io_read_count
                cached.prev_io_write_count = info.io_write_count
            return

        dead_keys: list[tuple[int, float]] = []
        for key, cached in self._cache.items():
            try:
                try:
                    cached.proc.cpu_percent(None)
                except psutil.AccessDenied:
                    pass
                io_rb, io_wb, io_rc, io_wc = _read_io_counters(cached.proc)
                if io_rb is not None:
                    cached.prev_io_read_bytes = io_rb
                if io_wb is not None:
                    cached.prev_io_write_bytes = io_wb
                if io_rc is not None:
                    cached.prev_io_read_count = io_rc
                if io_wc is not None:
                    cached.prev_io_write_count = io_wc
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                dead_keys.append(key)
        for key in dead_keys:
            self._cache.pop(key, None)
