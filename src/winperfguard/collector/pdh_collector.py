"""Native Windows ``pdh.dll`` collector using ``ctypes`` (zero WMI, zero admin).

Rules enforced (WPG-ARCH-001 v1.2):
- Uses ``PdhAddEnglishCounterW`` so counter paths work on both Traditional
  Chinese and English Windows 11 locales.
- Performs baseline warmup ``PdhCollectQueryData`` on initialization.
- Applies ``PDH_FMT_DOUBLE | PDH_FMT_NOCAP100`` to ``% Processor Performance``
  and ``% Disk Time`` so turbo (>100%) and multi-queue (>100%) values stay intact.
- Multiplies ``Avg. Disk sec/Read`` and ``Write`` by ``1000.0`` (ms).
- Uses interval-averaged ``Avg. Disk Queue Length``.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
from dataclasses import dataclass
import math
import sys
from typing import Any

PDH_HQUERY = ctypes.c_void_p
PDH_HCOUNTER = ctypes.c_void_p

ERROR_SUCCESS = 0x00000000
PDH_CSTATUS_VALID_DATA = 0x00000000
PDH_CSTATUS_NEW_DATA = 0x00000001
PDH_MORE_DATA = 0x800007D2

PDH_FMT_DOUBLE = 0x00000200
PDH_FMT_NOCAP100 = 0x00008000
PDH_FMT_DOUBLE_NOCAP100 = PDH_FMT_DOUBLE | PDH_FMT_NOCAP100

COUNTER_CPU_PERF = r"\Processor Information(_Total)\% Processor Performance"
COUNTER_DISK_BUSY = r"\PhysicalDisk(_Total)\% Disk Time"
COUNTER_DISK_READ_SEC = r"\PhysicalDisk(_Total)\Avg. Disk sec/Read"
COUNTER_DISK_WRITE_SEC = r"\PhysicalDisk(_Total)\Avg. Disk sec/Write"
COUNTER_DISK_QUEUE = r"\PhysicalDisk(_Total)\Avg. Disk Queue Length"


class _PdhValueUnion(ctypes.Union):
    _fields_ = [
        ("longValue", ctypes.c_long),
        ("doubleValue", ctypes.c_double),
        ("largeValue", ctypes.c_longlong),
        ("AnsiStringValue", ctypes.c_char_p),
        ("WideStringValue", ctypes.c_wchar_p),
    ]


class PDH_FMT_COUNTERVALUE(ctypes.Structure):
    """64-bit layout: 4-byte CStatus + 4-byte pad + 8-byte union = 16 bytes."""

    _fields_ = [
        ("CStatus", wt.DWORD),
        ("value", _PdhValueUnion),
    ]


class PDH_FMT_COUNTERVALUE_ITEM_W(ctypes.Structure):
    """64-bit layout: 8-byte LPWSTR + 16-byte PDH_FMT_COUNTERVALUE = 24 bytes."""

    _fields_ = [
        ("szName", wt.LPWSTR),
        ("FmtValue", PDH_FMT_COUNTERVALUE),
    ]


def load_pdh_dll() -> Any:
    """Load ``pdh.dll`` and configure exact ctypes signatures."""
    if sys.platform != "win32":
        raise OSError("pdh.dll is only available on Windows.")

    pdh = ctypes.WinDLL("pdh.dll")
    pdh.PdhOpenQueryW.argtypes = [
        wt.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(PDH_HQUERY),
    ]
    pdh.PdhOpenQueryW.restype = wt.DWORD

    pdh.PdhAddEnglishCounterW.argtypes = [
        PDH_HQUERY,
        wt.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(PDH_HCOUNTER),
    ]
    pdh.PdhAddEnglishCounterW.restype = wt.DWORD

    pdh.PdhCollectQueryData.argtypes = [PDH_HQUERY]
    pdh.PdhCollectQueryData.restype = wt.DWORD

    pdh.PdhGetFormattedCounterValue.argtypes = [
        PDH_HCOUNTER,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(PDH_FMT_COUNTERVALUE),
    ]
    pdh.PdhGetFormattedCounterValue.restype = wt.DWORD

    pdh.PdhGetFormattedCounterArrayW.argtypes = [
        PDH_HCOUNTER,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        ctypes.c_void_p,
    ]
    pdh.PdhGetFormattedCounterArrayW.restype = wt.DWORD

    pdh.PdhCloseQuery.argtypes = [PDH_HQUERY]
    pdh.PdhCloseQuery.restype = wt.DWORD

    return pdh


def _clean_metric_value(val: float, *, allow_negative: bool = False) -> float | None:
    if not math.isfinite(val):
        return None
    if not allow_negative and val < 0.0:
        return 0.0
    return float(val)


def read_counter_array(
    pdh: Any,
    counter_handle: PDH_HCOUNTER,
    fmt: int = PDH_FMT_DOUBLE,
    max_retries: int = 3,
) -> list[tuple[str, float]]:
    """Read a multi-instance PDH counter via ``PdhGetFormattedCounterArrayW``.

    Returns ``[(instance_name, float_value), ...]`` containing only valid,
    finite entries. Handles buffer growth races cleanly.
    """
    if not counter_handle or not counter_handle.value:
        return []

    buf_size = wt.DWORD(0)
    item_count = wt.DWORD(0)

    for _ in range(max_retries):
        rc = pdh.PdhGetFormattedCounterArrayW(
            counter_handle,
            fmt,
            ctypes.byref(buf_size),
            ctypes.byref(item_count),
            None,
        )
        if rc not in (ERROR_SUCCESS, PDH_MORE_DATA) or buf_size.value == 0:
            return []

        buf = (ctypes.c_byte * buf_size.value)()
        rc = pdh.PdhGetFormattedCounterArrayW(
            counter_handle,
            fmt,
            ctypes.byref(buf_size),
            ctypes.byref(item_count),
            buf,
        )
        if rc == PDH_MORE_DATA:
            continue
        if rc != ERROR_SUCCESS:
            return []

        results: list[tuple[str, float]] = []
        items = ctypes.cast(buf, ctypes.POINTER(PDH_FMT_COUNTERVALUE_ITEM_W))
        for i in range(item_count.value):
            item = items[i]
            if item.FmtValue.CStatus not in (
                PDH_CSTATUS_VALID_DATA,
                PDH_CSTATUS_NEW_DATA,
            ):
                continue
            name = item.szName
            if not name:
                continue
            val = _clean_metric_value(item.FmtValue.value.doubleValue)
            if val is None:
                continue
            results.append((name, val))
        return results

    return []


@dataclass
class PdhSnapshot:
    """Single-tick native Windows PDH blind-spot snapshot."""

    cpu_perf_pct: float | None = None
    disk_busy_pct: float | None = None
    disk_avg_read_ms: float | None = None
    disk_avg_write_ms: float | None = None
    disk_avg_queue_len: float | None = None


_COUNTER_SPECS: tuple[tuple[str, str, int, float], ...] = (
    ("cpu_perf_pct", COUNTER_CPU_PERF, PDH_FMT_DOUBLE_NOCAP100, 1.0),
    ("disk_busy_pct", COUNTER_DISK_BUSY, PDH_FMT_DOUBLE_NOCAP100, 1.0),
    ("disk_avg_read_ms", COUNTER_DISK_READ_SEC, PDH_FMT_DOUBLE, 1000.0),
    ("disk_avg_write_ms", COUNTER_DISK_WRITE_SEC, PDH_FMT_DOUBLE, 1000.0),
    ("disk_avg_queue_len", COUNTER_DISK_QUEUE, PDH_FMT_DOUBLE, 1.0),
)


class PdhSystemCollector:
    """Persistent low-overhead PDH query for CPU throttling and disk latency."""

    def __init__(self, pdh_dll: Any | None = None) -> None:
        self._pdh: Any | None = None
        self._query = PDH_HQUERY()
        self._counters: dict[str, tuple[PDH_HCOUNTER, int, float]] = {}
        self._warmed_up = False
        self._open = False

        try:
            self._pdh = pdh_dll if pdh_dll is not None else load_pdh_dll()
            rc = self._pdh.PdhOpenQueryW(None, None, ctypes.byref(self._query))
            if rc != ERROR_SUCCESS or not self._query.value:
                self._query = PDH_HQUERY()
                return
            self._open = True

            for field_name, counter_path, fmt, scale in _COUNTER_SPECS:
                hc = PDH_HCOUNTER()
                add_rc = self._pdh.PdhAddEnglishCounterW(
                    self._query, counter_path, None, ctypes.byref(hc)
                )
                if add_rc == ERROR_SUCCESS and hc.value:
                    self._counters[field_name] = (hc, fmt, scale)

            if self._counters:
                # Baseline warmup sample required by rate-based PDH counters.
                warm_rc = self._pdh.PdhCollectQueryData(self._query)
                self._warmed_up = warm_rc == ERROR_SUCCESS
        except OSError:
            self.close()

    @property
    def is_open(self) -> bool:
        return self._open

    @property
    def counter_names(self) -> tuple[str, ...]:
        return tuple(self._counters.keys())

    def reset_baseline(self) -> None:
        """Take a fresh baseline sample (e.g. immediately after sleep/wake)."""
        if not self._open or not self._pdh or not self._counters:
            return
        rc = self._pdh.PdhCollectQueryData(self._query)
        self._warmed_up = rc == ERROR_SUCCESS

    def collect(self) -> PdhSnapshot:
        """Collect and format all registered PDH counters."""
        snap = PdhSnapshot()
        if not self._open or not self._pdh or not self._counters:
            return snap

        rc = self._pdh.PdhCollectQueryData(self._query)
        if rc != ERROR_SUCCESS:
            return snap

        if not self._warmed_up:
            self._warmed_up = True
            return snap

        for field_name, (hc, fmt, scale) in self._counters.items():
            raw_val = PDH_FMT_COUNTERVALUE()
            frc = self._pdh.PdhGetFormattedCounterValue(
                hc, fmt, None, ctypes.byref(raw_val)
            )
            if frc != ERROR_SUCCESS:
                continue
            if raw_val.CStatus not in (
                PDH_CSTATUS_VALID_DATA,
                PDH_CSTATUS_NEW_DATA,
            ):
                continue
            cleaned = _clean_metric_value(raw_val.value.doubleValue)
            if cleaned is None:
                continue
            setattr(snap, field_name, cleaned * scale)

        return snap

    def close(self) -> None:
        """Idempotently release the persistent PDH query handle."""
        if self._open and self._pdh is not None and self._query.value:
            try:
                self._pdh.PdhCloseQuery(self._query)
            except Exception:
                pass
        self._query = PDH_HQUERY()
        self._counters.clear()
        self._warmed_up = False
        self._open = False

    def __enter__(self) -> PdhSystemCollector:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
