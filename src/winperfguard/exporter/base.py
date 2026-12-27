"""Shared ``ReportPayload v1.3`` data models and pure-Python formatting helpers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
import math
import re
from typing import Any

RULE_LABELS: dict[str, str] = {
    "RULE_A_MULTI_CORE": "規則 A：多核持續滿載",
    "RULE_B_SINGLE_PROC": "規則 B：單程持續高佔",
    "RULE_C_MEM_LEAK": "規則 C：記憶體洩漏／磁碟大流量",
    "RULE_D_THROTTLING": "規則 D：過熱降頻／電源鎖頻",
    "RULE_E_DISK_LATENCY": "規則 E：硬碟低流量高延遲／低空間",
    "RULE_F_DPC_ISR": "規則 F：驅動 DPC／ISR 中斷異常",
    "RULE_G_GPU_BOTTLENECK": "規則 G：GPU／VRAM 瓶頸（選配）",
}

_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/))([^\\/:*?\"<>|\s]+)", re.IGNORECASE
)
_DOMAIN_USER_RE = re.compile(
    r"\b(?!NT AUTHORITY(?:\\\\|\\)|BUILTIN(?:\\\\|\\))([A-Za-z0-9._-]+(?:\\\\|\\))([A-Za-z0-9._-]+)\b"
)
_SYSTEM_ACCOUNT_PREFIXES = ("nt authority\\", "builtin\\")


def format_iso(ts: int | float) -> str:
    """Format a Unix epoch timestamp as local timezone ISO-8601."""
    val = float(ts)
    try:
        return datetime.fromtimestamp(val).astimezone().isoformat(timespec="seconds")
    except (OSError, ValueError, OverflowError):
        return ""


def percentile(values: Sequence[float], p: float) -> float | None:
    """Linear-interpolated percentile without numpy."""
    if not values:
        return None
    cleaned = sorted(float(v) for v in values if math.isfinite(float(v)))
    if not cleaned:
        return None
    if len(cleaned) == 1:
        return cleaned[0]
    rank = max(0.0, min(100.0, p)) / 100.0 * (len(cleaned) - 1)
    lo = int(math.floor(rank))
    hi = min(len(cleaned) - 1, lo + 1)
    frac = rank - lo
    return cleaned[lo] + (cleaned[hi] - cleaned[lo]) * frac


def truncate_text(text: str | None, max_len: int = 240) -> str:
    """Truncate text cleanly to ``max_len`` characters."""
    if not text:
        return ""
    s = str(text)
    if len(s) <= max_len:
        return s
    return s[: max(0, max_len - 3)] + "..."


def mask_sensitive_text(text: str | None) -> str | None:
    """Mask Windows user profile directories (single/double backslash or slash) and ``DOMAIN\\user`` identifiers."""
    if text is None:
        return None
    masked = _WIN_USER_PATH_RE.sub(r"\1[USER]", text)
    # Only apply domain\user masking when string is not already a full filesystem path
    if ":\\" not in masked and ":/" not in masked and "[ACCESS_DENIED]" not in masked:
        masked = _DOMAIN_USER_RE.sub(r"[DOMAIN]\\[USER]", masked)
    return masked


def mask_username_value(val: str | None) -> str | None:
    """Mask a standalone username field while preserving system/sentinel tokens."""
    if val is None:
        return None
    stripped = str(val).strip()
    if not stripped or stripped == "[ACCESS_DENIED]":
        return val
    if stripped.lower().startswith(_SYSTEM_ACCOUNT_PREFIXES):
        return val
    return "[MASKED_USER]"


def safe_div(num: float, den: float, default: float = 0.0) -> float:
    return num / den if den else default


@dataclass
class HostProfile:
    os: str = "Windows 11"
    logical_cores: int = 12
    sampling_interval_sec: int = 15
    privilege_mode: str = "STANDARD_USER"
    gpu_monitor_enabled: bool = False
    power_source: str = "AC_OR_DESKTOP"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GapRecord:
    start_iso: str
    end_iso: str
    duration_sec: int
    is_reboot: bool
    reason: str = "TIMESTAMP_GAP"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SessionSummary:
    session_id: int
    boot_session_id: int
    power_source: str
    start_iso: str
    end_iso: str
    sample_count: int
    avg_total_cpu_pct: float
    peak_total_cpu_pct: float
    avg_mem_pct: float
    peak_mem_pct: float
    min_cpu_perf_pct: float | None = None
    incident_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisWindow:
    start_ts: int
    end_ts: int
    start_iso: str
    end_iso: str
    total_samples: int
    wake_gaps: int
    reboot_count: int = 0
    gaps: list[GapRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
            "start_iso": self.start_iso,
            "end_iso": self.end_iso,
            "total_samples": self.total_samples,
            "wake_gaps": self.wake_gaps,
            "reboot_count": self.reboot_count,
            "gaps": [g.to_dict() for g in self.gaps],
        }


@dataclass
class ExecutiveKpis:
    avg_total_cpu_pct: float = 0.0
    peak_total_cpu_pct: float = 0.0
    max_simultaneous_cores_over_90: int = 0
    unattributed_system_cpu_avg_pct: float = 0.0
    unattributed_system_cpu_peak_pct: float = 0.0
    min_cpu_perf_pct_on_ac: float | None = None
    avg_cpu_perf_pct: float | None = None
    avg_mem_pct: float = 0.0
    peak_mem_pct: float = 0.0
    peak_swap_pct: float = 0.0
    p95_disk_latency_ms: float | None = None
    max_disk_busy_pct: float | None = None
    max_avg_disk_queue_len: float | None = None
    max_dpc_isr_pct: float | None = None
    avg_dpc_isr_pct: float | None = None
    sys_drive_free_pct: float | None = None
    min_sys_drive_free_pct: float | None = None
    max_timer_jitter_ms: int | None = None
    hung_window_count: int = 0
    max_gpu_total_pct: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProcessSummaryItem:
    pid: int
    ppid: int | None
    parent_name: str | None
    name: str
    exe_path: str | None
    cmdline: str | None
    username: str | None
    access_status: str
    sample_count: int
    avg_cpu_pct: float
    peak_cpu_pct: float
    cumulative_cpu_pct: float
    equiv_cores_avg: float
    whole_machine_pct_avg: float
    peak_rss_mb: float
    avg_rss_mb: float
    total_iops: int
    total_read_iops: int
    total_write_iops: int
    total_io_mb: float
    peak_gpu_pct: float | None = None
    peak_gpu_shared_mb: float | None = None
    parent_chain: list[str] = field(default_factory=list)
    boot_session_id: int = 1
    create_time_iso: str = ""
    samples_seen: int = 0
    window_total_samples: int = 0
    active_equiv_cores_avg: float = 0.0
    peak_single_core_pct: float = 0.0
    peak_whole_machine_pct: float = 0.0
    total_io_ops: int = 0
    total_read_ops: int = 0
    total_write_ops: int = 0
    avg_iops: float = 0.0
    avg_bytes_per_op: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentSummary:
    event_id: int
    rule: str
    severity: str
    start_ts: int
    end_ts: int
    start_iso: str
    end_iso: str
    duration_sec: int
    affected_cores: list[int] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    top_pid: int | None = None
    top_process_name: str | None = None
    top_cmdline: str | None = None
    peak_cpu_pct: float | None = None
    avg_cpu_pct: float | None = None
    top_offenders_by_iops: list[dict[str, Any]] = field(default_factory=list)
    top_offenders_by_cpu: list[dict[str, Any]] = field(default_factory=list)
    offline_hint: str = ""
    started_before_window: bool = False
    target_process: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "rule": self.rule,
            "severity": self.severity,
            "start": self.start_iso,
            "end": self.end_iso,
            "duration_sec": self.duration_sec,
            "started_before_window": self.started_before_window,
            "affected_cores": self.affected_cores,
            "target_process": self.target_process,
            "evidence": self.evidence,
            "top_pid": self.top_pid,
            "top_process_name": self.top_process_name,
            "top_cmdline": self.top_cmdline,
            "peak_cpu_pct": self.peak_cpu_pct,
            "avg_cpu_pct": self.avg_cpu_pct,
            "top_offenders_by_iops": self.top_offenders_by_iops,
            "top_offenders_by_cpu": self.top_offenders_by_cpu,
            "offline_hint": self.offline_hint,
        }


@dataclass
class TimelinePoint:
    ts: int
    iso: str
    cpu_total_pct: float
    per_core: list[float]
    cpu_perf_pct: float | None
    mem_pct: float
    disk_busy_pct: float | None
    disk_latency_ms: float | None
    disk_avg_queue_len: float | None
    dpc_isr_pct: float | None
    gpu_total_pct: float | None
    marker_flag: str | None


@dataclass
class ReportPayload:
    schema_version: str
    generated_at_iso: str
    host_profile: HostProfile
    analysis_window: AnalysisWindow
    executive_kpis: ExecutiveKpis
    anomaly_incidents: list[IncidentSummary] = field(default_factory=list)
    top_10_by_cpu: list[ProcessSummaryItem] = field(default_factory=list)
    top_10_by_iops: list[ProcessSummaryItem] = field(default_factory=list)
    top_10_by_io_bytes: list[ProcessSummaryItem] = field(default_factory=list)
    top_10_by_memory: list[ProcessSummaryItem] = field(default_factory=list)
    session_summaries: list[SessionSummary] = field(default_factory=list)
    unattributed_cpu_note: str = ""
    recommendations: list[str] = field(default_factory=list)
    timeline: list[TimelinePoint] = field(default_factory=list)
    ai_enhanced_summary: str | None = None


def downsample_timeline(
    points: list[TimelinePoint], max_points: int = 240
) -> list[TimelinePoint]:
    """Bucket-downsample timeline points while preserving peak values."""
    if len(points) <= max_points or max_points <= 0:
        return points

    bucket_size = len(points) / float(max_points)
    out: list[TimelinePoint] = []
    for i in range(max_points):
        start_idx = int(i * bucket_size)
        end_idx = max(start_idx + 1, int((i + 1) * bucket_size))
        chunk = points[start_idx:end_idx]
        if not chunk:
            continue
        peak_pt = max(chunk, key=lambda pt: pt.cpu_total_pct)
        num_cores = max((len(pt.per_core) for pt in chunk), default=0)
        core_peaks = [
            max((pt.per_core[c] for pt in chunk if c < len(pt.per_core)), default=0.0)
            for c in range(num_cores)
        ]
        perf_vals = [pt.cpu_perf_pct for pt in chunk if pt.cpu_perf_pct is not None]
        busy_vals = [pt.disk_busy_pct for pt in chunk if pt.disk_busy_pct is not None]
        lat_vals = [pt.disk_latency_ms for pt in chunk if pt.disk_latency_ms is not None]
        q_vals = [pt.disk_avg_queue_len for pt in chunk if pt.disk_avg_queue_len is not None]
        dpc_vals = [pt.dpc_isr_pct for pt in chunk if pt.dpc_isr_pct is not None]
        gpu_vals = [pt.gpu_total_pct for pt in chunk if pt.gpu_total_pct is not None]
        marker = next((pt.marker_flag for pt in chunk if pt.marker_flag), None)

        out.append(
            TimelinePoint(
                ts=peak_pt.ts,
                iso=peak_pt.iso,
                cpu_total_pct=peak_pt.cpu_total_pct,
                per_core=core_peaks,
                cpu_perf_pct=min(perf_vals) if perf_vals else None,
                mem_pct=max(pt.mem_pct for pt in chunk),
                disk_busy_pct=max(busy_vals) if busy_vals else None,
                disk_latency_ms=max(lat_vals) if lat_vals else None,
                disk_avg_queue_len=max(q_vals) if q_vals else None,
                dpc_isr_pct=max(dpc_vals) if dpc_vals else None,
                gpu_total_pct=max(gpu_vals) if gpu_vals else None,
                marker_flag=marker,
            )
        )
    return out
