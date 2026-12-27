"""Seven-rule sliding-window anomaly detection engine (Rules A–G, v1.3)."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
import json
from typing import Any

from winperfguard.collector.sampler import TickData
from winperfguard.storage.db import (
    AnomalyEventRecord,
    MetricsDatabase,
    ProcessSampleRecord,
)

RULE_A_MULTI_CORE = "RULE_A_MULTI_CORE"
RULE_B_SINGLE_PROC = "RULE_B_SINGLE_PROC"
RULE_C_MEM_LEAK = "RULE_C_MEM_LEAK"
RULE_D_THROTTLING = "RULE_D_THROTTLING"
RULE_E_DISK_LATENCY = "RULE_E_DISK_LATENCY"
RULE_F_DPC_ISR = "RULE_F_DPC_ISR"
RULE_G_GPU_BOTTLENECK = "RULE_G_GPU_BOTTLENECK"

MIB = 1024 * 1024
MEM_LEAK_WINDOW_SEC = 3600
MEM_LEAK_MIN_BASE_BYTES = 100 * MIB
MEM_LEAK_DELTA_BYTES = 250 * MIB
MEM_LEAK_MIN_GROWTH_RATIO = 0.50
MEM_LEAK_MIN_DURATION_SEC = 1800
MEM_LEAK_TAIL_WINDOW_SEC = 900
MEM_LEAK_TAIL_PEAK_RATIO = 0.85
MEM_LEAK_CLOSE_TAIL_RATIO = 0.80
MEM_LEAK_EXCLUDED_NAMES = frozenset({"memory compression"})


@dataclass
class _ActiveEvent:
    key: Any
    rule: str
    severity: str
    start_time: int
    end_time: int
    event_id: int | None
    peak_cpu_pct: float | None
    cpu_samples: list[float] = field(default_factory=list)
    top_pid: int | None = None
    top_process_name: str | None = None
    top_cmdline: str | None = None
    affected_cores_json: str | None = None
    evidence_json: str | None = None
    root_cause_hint: str | None = None

    def to_record(self) -> AnomalyEventRecord:
        avg_cpu = (
            round(sum(self.cpu_samples) / len(self.cpu_samples), 2)
            if self.cpu_samples
            else None
        )
        return AnomalyEventRecord(
            start_time=self.start_time,
            end_time=self.end_time,
            duration_sec=max(0, self.end_time - self.start_time),
            severity=self.severity,
            rule_triggered=self.rule,
            affected_cores_json=self.affected_cores_json,
            evidence_json=self.evidence_json,
            top_pid=self.top_pid,
            top_proc_uid=None,
            top_process_name=self.top_process_name,
            top_cmdline=self.top_cmdline,
            peak_cpu_pct=(
                round(self.peak_cpu_pct, 2)
                if self.peak_cpu_pct is not None
                else None
            ),
            avg_cpu_pct=avg_cpu,
            root_cause_hint=self.root_cause_hint,
        )


@dataclass
class _StreakState:
    count: int = 0
    start_time: int | None = None

    def hit(self, ts: int) -> int:
        if self.count == 0:
            self.start_time = ts
        self.count += 1
        return self.count

    def reset(self) -> None:
        self.count = 0
        self.start_time = None


@dataclass
class _ProcTimesState:
    prev_user: float | None = None
    prev_sys: float | None = None


@dataclass(frozen=True)
class EvaluationResult:
    """Output of evaluating one tick against Rules A–G."""

    new_events: list[AnomalyEventRecord]
    active_rules: set[str]
    has_active_anomaly: bool
    closed_event_count: int


def _build_target_process(sample: ProcessSampleRecord) -> dict[str, Any]:
    return {
        "pid": sample.catalog.pid,
        "name": sample.catalog.name,
        "exe_path": sample.catalog.exe_path,
        "cmdline": sample.catalog.cmdline,
        "access_status": sample.catalog.access_status,
    }


def _compute_rss_slope_mb_per_hr(hist: Sequence[tuple[int, int]]) -> float:
    """Ordinary least-squares slope in MB/hour using pure Python."""
    n = len(hist)
    if n < 2:
        return 0.0
    t0 = hist[0][0]
    xs = [(t - t0) / 3600.0 for t, _ in hist]
    ys = [r / float(MIB) for _, r in hist]
    x_mean = sum(xs) / n
    y_mean = sum(ys) / n
    denom = sum((x - x_mean) ** 2 for x in xs)
    if denom <= 0.0:
        return 0.0
    numer = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, ys))
    return numer / denom


def _top_cpu_offenders(
    samples: list[ProcessSampleRecord],
    limit: int = 5,
    logical_cores: int = 12,
) -> list[dict[str, Any]]:
    ranked = sorted(samples, key=lambda s: s.metrics.cpu_pct, reverse=True)[:limit]
    cores = max(1, logical_cores)
    return [
        {
            "pid": s.catalog.pid,
            "ppid": s.catalog.ppid,
            "parent_name": s.catalog.parent_name,
            "name": s.catalog.name,
            "exe_path": s.catalog.exe_path,
            "cmdline": s.catalog.cmdline,
            "cpu_single_core_pct": round(s.metrics.cpu_pct, 2),
            "cpu_whole_machine_pct": round(s.metrics.cpu_pct / cores, 2),
            "access_status": s.catalog.access_status,
        }
        for s in ranked
        if s.metrics.cpu_pct > 0.0
    ]


def _top_iops_offenders(
    samples: list[ProcessSampleRecord], limit: int = 5
) -> list[dict[str, Any]]:
    ranked = sorted(
        samples,
        key=lambda s: (s.metrics.io_read_count or 0)
        + (s.metrics.io_write_count or 0),
        reverse=True,
    )[:limit]
    out: list[dict[str, Any]] = []
    for s in ranked:
        iops = (s.metrics.io_read_count or 0) + (s.metrics.io_write_count or 0)
        if iops <= 0:
            continue
        out.append(
            {
                "pid": s.catalog.pid,
                "name": s.catalog.name,
                "exe_path": s.catalog.exe_path,
                "cmdline": s.catalog.cmdline,
                "iops_delta": iops,
                "read_iops": s.metrics.io_read_count or 0,
                "write_iops": s.metrics.io_write_count or 0,
                "access_status": s.catalog.access_status,
            }
        )
    return out


def _top_gpu_offenders(
    samples: list[ProcessSampleRecord], limit: int = 5
) -> list[dict[str, Any]]:
    gpu_procs = [
        s
        for s in samples
        if (s.metrics.gpu_pct or 0.0) > 0.0
        or (s.metrics.gpu_shared_mem_bytes or 0) > 0
    ]
    ranked = sorted(
        gpu_procs,
        key=lambda s: (s.metrics.gpu_pct or 0.0, s.metrics.gpu_shared_mem_bytes or 0),
        reverse=True,
    )[:limit]
    return [
        {
            "pid": s.catalog.pid,
            "name": s.catalog.name,
            "gpu_pct": round(s.metrics.gpu_pct or 0.0, 2),
            "gpu_shared_mem_bytes": s.metrics.gpu_shared_mem_bytes or 0,
        }
        for s in ranked
    ]


def _affected_cores(cpu_per_core_json: str) -> list[int]:
    try:
        values = json.loads(cpu_per_core_json)
        return [i for i, v in enumerate(values) if float(v) >= 90.0]
    except (ValueError, TypeError):
        return []


def _classify_user_sys_hint(
    curr_user: float | None,
    curr_sys: float | None,
    prev: _ProcTimesState | None,
) -> str:
    if curr_user is None or curr_sys is None:
        return "單一行程持續高 CPU 佔用（無法取得 User/Sys 時間拆分）。"
    if prev is not None and prev.prev_user is not None and prev.prev_sys is not None:
        du = max(0.0, curr_user - prev.prev_user)
        ds = max(0.0, curr_sys - prev.prev_sys)
    else:
        du = max(0.0, curr_user)
        ds = max(0.0, curr_sys)

    total = du + ds
    if total <= 0.0:
        return "單一行程持續高 CPU 佔用。"
    user_ratio = du / total
    sys_ratio = ds / total
    if user_ratio > 0.85:
        return f"User 佔比 {user_ratio * 100:.1f}%（>85%），偏向運算迴圈或腳本卡死。"
    if sys_ratio > 0.40:
        return f"Sys 佔比 {sys_ratio * 100:.1f}%（>40%），偏向系統呼叫或檔案鎖競爭瓶頸。"
    return f"混合型負載（User {user_ratio * 100:.1f}% / Sys {sys_ratio * 100:.1f}%）。"


class AnomalyEngine:
    """Stateful sliding-window evaluator for WinPerfGuard Rules A–G."""

    def __init__(self) -> None:
        self._active: dict[Any, _ActiveEvent] = {}
        self._streaks: dict[Any, _StreakState] = {}
        self._rss_history: dict[tuple[int, float], deque[tuple[int, int]]] = {}
        self._proc_times: dict[tuple[int, float], _ProcTimesState] = {}

    @property
    def active_rules(self) -> set[str]:
        return {ev.rule for ev in self._active.values()}

    @property
    def has_active_anomaly(self) -> bool:
        return bool(self._active)

    def _get_streak(self, key: Any) -> _StreakState:
        st = self._streaks.get(key)
        if st is None:
            st = _StreakState()
            self._streaks[key] = st
        return st

    def _reset_all_on_wake(self) -> int:
        closed = len(self._active)
        self._active.clear()
        self._streaks.clear()
        self._proc_times.clear()
        return closed

    def _activate_or_update(
        self,
        *,
        key: Any,
        rule: str,
        severity: str,
        start_time: int,
        end_time: int,
        cpu_sample: float | None,
        top_pid: int | None,
        top_process_name: str | None,
        top_cmdline: str | None,
        affected_cores_json: str | None,
        evidence: dict[str, Any],
        root_cause_hint: str,
        db: MetricsDatabase | None,
        new_events: list[AnomalyEventRecord],
    ) -> None:
        evidence_json = json.dumps(evidence, ensure_ascii=False)
        existing = self._active.get(key)
        if existing is None:
            ev = _ActiveEvent(
                key=key,
                rule=rule,
                severity=severity,
                start_time=start_time,
                end_time=end_time,
                event_id=None,
                peak_cpu_pct=cpu_sample,
                cpu_samples=[cpu_sample] if cpu_sample is not None else [],
                top_pid=top_pid,
                top_process_name=top_process_name,
                top_cmdline=top_cmdline,
                affected_cores_json=affected_cores_json,
                evidence_json=evidence_json,
                root_cause_hint=root_cause_hint,
            )
            record = ev.to_record()
            if db is not None:
                ev.event_id = db.insert_anomaly_event(record)
            self._active[key] = ev
            new_events.append(record)
        else:
            existing.end_time = end_time
            existing.severity = severity
            existing.evidence_json = evidence_json
            existing.root_cause_hint = root_cause_hint
            if affected_cores_json is not None:
                existing.affected_cores_json = affected_cores_json
            if top_pid is not None:
                existing.top_pid = top_pid
                existing.top_process_name = top_process_name
                existing.top_cmdline = top_cmdline
            if cpu_sample is not None:
                existing.cpu_samples.append(cpu_sample)
                if (
                    existing.peak_cpu_pct is None
                    or cpu_sample > existing.peak_cpu_pct
                ):
                    existing.peak_cpu_pct = cpu_sample
            if db is not None and existing.event_id is not None:
                avg_cpu = (
                    round(sum(existing.cpu_samples) / len(existing.cpu_samples), 2)
                    if existing.cpu_samples
                    else None
                )
                db.update_anomaly_event(
                    existing.event_id,
                    end_time=existing.end_time,
                    duration_sec=max(0, existing.end_time - existing.start_time),
                    severity=existing.severity,
                    affected_cores_json=existing.affected_cores_json,
                    evidence_json=existing.evidence_json,
                    top_pid=existing.top_pid,
                    top_process_name=existing.top_process_name,
                    top_cmdline=existing.top_cmdline,
                    peak_cpu_pct=(
                        round(existing.peak_cpu_pct, 2)
                        if existing.peak_cpu_pct is not None
                        else None
                    ),
                    avg_cpu_pct=avg_cpu,
                    root_cause_hint=existing.root_cause_hint,
                )

    def _close_key(self, key: Any) -> int:
        if key in self._active:
            del self._active[key]
            return 1
        return 0

    def evaluate(
        self, tick: TickData, db: MetricsDatabase | None = None
    ) -> EvaluationResult:
        """Evaluate one ``TickData`` snapshot against Rules A–G."""
        if tick.is_wake_reset:
            closed = self._reset_all_on_wake()
            return EvaluationResult(
                new_events=[],
                active_rules=set(),
                has_active_anomaly=False,
                closed_event_count=closed,
            )

        sys_m = tick.system
        ts = sys_m.timestamp
        procs = tick.all_processes
        new_events: list[AnomalyEventRecord] = []
        closed_count = 0

        # --- Rule A: Multi-core saturation (CRITICAL) ---
        streak_a = self._get_streak("RULE_A")
        if sys_m.cores_over_90_count >= 3:
            if streak_a.hit(ts) >= 3:
                cores = _affected_cores(sys_m.cpu_per_core_json)
                top5 = _top_cpu_offenders(procs, 5, logical_cores=tick.logical_cores)
                top_iops_a = _top_iops_offenders(procs, 3)
                top_item = top5[0] if top5 else None
                self._activate_or_update(
                    key="RULE_A",
                    rule=RULE_A_MULTI_CORE,
                    severity="CRITICAL",
                    start_time=streak_a.start_time or ts,
                    end_time=ts,
                    cpu_sample=sys_m.cpu_total_pct,
                    top_pid=top_item["pid"] if top_item else None,
                    top_process_name=top_item["name"] if top_item else None,
                    top_cmdline=top_item["cmdline"] if top_item else None,
                    affected_cores_json=json.dumps(cores),
                    evidence={
                        "cores_over_90_count": sys_m.cores_over_90_count,
                        "cpu_total_pct": sys_m.cpu_total_pct,
                        "unattributed_cpu_pct": tick.unattributed_cpu_pct,
                        "top_offenders": top5,
                        "top_offenders_by_iops": top_iops_a,
                    },
                    root_cause_hint=(
                        f"{sys_m.cores_over_90_count} 個核心持續 >= 90%，"
                        + (
                            f"首要高佔用行程為 {top_item['name']} (PID {top_item['pid']})。"
                            if top_item
                            else "請留意未歸因系統 CPU 差額。"
                        )
                    ),
                    db=db,
                    new_events=new_events,
                )
        else:
            streak_a.reset()
            closed_count += self._close_key("RULE_A")

        # --- Rule B: Single process sustained >= 100% (WARNING) ---
        seen_b_keys: set[tuple[str, int, float]] = set()
        seen_proc_keys: set[tuple[int, float]] = set()
        for sample in procs:
            pkey = (sample.catalog.pid, sample.catalog.create_time)
            seen_proc_keys.add(pkey)
            bkey = ("RULE_B", pkey[0], pkey[1])
            seen_b_keys.add(bkey)

            prev_times = self._proc_times.get(pkey)
            if sample.metrics.cpu_pct >= 100.0:
                streak_b = self._get_streak(bkey)
                if streak_b.hit(ts) >= 4:
                    hint = _classify_user_sys_hint(
                        sample.metrics.cpu_times_user,
                        sample.metrics.cpu_times_sys,
                        prev_times,
                    )
                    self._activate_or_update(
                        key=bkey,
                        rule=RULE_B_SINGLE_PROC,
                        severity="WARNING",
                        start_time=streak_b.start_time or ts,
                        end_time=ts,
                        cpu_sample=sample.metrics.cpu_pct,
                        top_pid=sample.catalog.pid,
                        top_process_name=sample.catalog.name,
                        top_cmdline=sample.catalog.cmdline,
                        affected_cores_json=None,
                        evidence={
                            "cpu_single_core_pct": round(sample.metrics.cpu_pct, 2),
                            "equiv_cores": round(sample.metrics.cpu_pct / 100.0, 2),
                            "whole_machine_pct": round(
                                sample.metrics.cpu_pct / max(1, tick.logical_cores),
                                2,
                            ),
                            "parent_name": sample.catalog.parent_name,
                            "access_status": sample.catalog.access_status,
                            "target_process": _build_target_process(sample),
                        },
                        root_cause_hint=hint,
                        db=db,
                        new_events=new_events,
                    )
            else:
                self._get_streak(bkey).reset()
                closed_count += self._close_key(bkey)

            self._proc_times[pkey] = _ProcTimesState(
                prev_user=sample.metrics.cpu_times_user,
                prev_sys=sample.metrics.cpu_times_sys,
            )

            # --- Rule C1: Memory leak (strict v1.3 multi-gate filter) ---
            proc_name_lower = (sample.catalog.name or "").strip().lower()
            ckey = ("RULE_C_MEM", pkey[0], pkey[1])
            if proc_name_lower in MEM_LEAK_EXCLUDED_NAMES:
                closed_count += self._close_key(ckey)
                self._rss_history.pop(pkey, None)
            elif sample.metrics.rss_bytes is not None:
                hist = self._rss_history.get(pkey)
                if hist is None:
                    hist = deque()
                    self._rss_history[pkey] = hist
                hist.append((ts, sample.metrics.rss_bytes))
                while hist and (ts - hist[0][0]) > MEM_LEAK_WINDOW_SEC:
                    hist.popleft()

                duration_sec = ts - hist[0][0] if hist else 0
                min_rss = min(r for _, r in hist)
                peak_rss = max(r for _, r in hist)
                delta_rss = sample.metrics.rss_bytes - min_rss
                slope_mb_per_hr = _compute_rss_slope_mb_per_hr(hist)
                tail_vals = [
                    r for t, r in hist if t >= ts - MEM_LEAK_TAIL_WINDOW_SEC
                ]
                tail_avg = (sum(tail_vals) / len(tail_vals)) if tail_vals else 0.0
                tail_to_peak_ratio = (tail_avg / peak_rss) if peak_rss > 0 else 0.0

                base_ok = (
                    duration_sec >= MEM_LEAK_MIN_DURATION_SEC
                    and min_rss >= MEM_LEAK_MIN_BASE_BYTES
                    and delta_rss >= MEM_LEAK_DELTA_BYTES
                    and (delta_rss / min_rss) >= MEM_LEAK_MIN_GROWTH_RATIO
                    and slope_mb_per_hr > 0.0
                )
                is_active_c = ckey in self._active
                required_tail_ratio = (
                    MEM_LEAK_CLOSE_TAIL_RATIO
                    if is_active_c
                    else MEM_LEAK_TAIL_PEAK_RATIO
                )

                if base_ok and tail_to_peak_ratio >= required_tail_ratio:
                    growth_pct = (delta_rss / min_rss) * 100.0
                    self._activate_or_update(
                        key=ckey,
                        rule=RULE_C_MEM_LEAK,
                        severity="INFO",
                        start_time=hist[0][0],
                        end_time=ts,
                        cpu_sample=sample.metrics.cpu_pct,
                        top_pid=sample.catalog.pid,
                        top_process_name=sample.catalog.name,
                        top_cmdline=sample.catalog.cmdline,
                        affected_cores_json=None,
                        evidence={
                            "rss_min_mb": round(min_rss / MIB, 1),
                            "rss_curr_mb": round(sample.metrics.rss_bytes / MIB, 1),
                            "rss_peak_mb": round(peak_rss / MIB, 1),
                            "rss_delta_mb": round(delta_rss / MIB, 1),
                            "growth_pct": round(growth_pct, 1),
                            "duration_sec": duration_sec,
                            "slope_mb_per_hr": round(slope_mb_per_hr, 2),
                            "tail_15m_avg_mb": round(tail_avg / MIB, 1),
                            "tail_to_peak_ratio": round(tail_to_peak_ratio, 3),
                            "target_process": _build_target_process(sample),
                        },
                        root_cause_hint=(
                            f"行程 {sample.catalog.name} (PID {sample.catalog.pid}) "
                            f"持續 {duration_sec // 60} 分鐘記憶體增加 "
                            f"{delta_rss / MIB:.1f} MB (+{growth_pct:.1f}%，"
                            f"斜率 +{slope_mb_per_hr:.1f} MB/hr)，疑似記憶體洩漏。"
                        ),
                        db=db,
                        new_events=new_events,
                    )
                elif is_active_c:
                    closed_count += self._close_key(ckey)
                    # Reset baseline to current point to prevent overlapping re-trigger.
                    self._rss_history[pkey] = deque([(ts, sample.metrics.rss_bytes)])

        # Clean up exited processes from Rule B/C state
        for active_key in list(self._active.keys()):
            if (
                isinstance(active_key, tuple)
                and active_key[0] == "RULE_B"
                and active_key not in seen_b_keys
            ):
                closed_count += self._close_key(active_key)
                self._streaks.pop(active_key, None)
            elif (
                isinstance(active_key, tuple)
                and active_key[0] == "RULE_C_MEM"
                and (active_key[1], active_key[2]) not in seen_proc_keys
            ):
                closed_count += self._close_key(active_key)

        for old_pkey in list(self._rss_history.keys()):
            if old_pkey not in seen_proc_keys:
                self._rss_history.pop(old_pkey, None)
        for old_pkey in list(self._proc_times.keys()):
            if old_pkey not in seen_proc_keys:
                self._proc_times.pop(old_pkey, None)

        # --- Rule C2: Sustained disk throughput > 150 MB/s (INFO) ---
        streak_c_io = self._get_streak("RULE_C_IO")
        if tick.disk_throughput_mb_s > 150.0:
            if streak_c_io.hit(ts) >= 3:
                self._activate_or_update(
                    key="RULE_C_IO",
                    rule=RULE_C_MEM_LEAK,
                    severity="INFO",
                    start_time=streak_c_io.start_time or ts,
                    end_time=ts,
                    cpu_sample=sys_m.cpu_total_pct,
                    top_pid=None,
                    top_process_name=None,
                    top_cmdline=None,
                    affected_cores_json=None,
                    evidence={
                        "throughput_mb_s": tick.disk_throughput_mb_s,
                        "disk_read_bytes": sys_m.disk_read_bytes,
                        "disk_write_bytes": sys_m.disk_write_bytes,
                    },
                    root_cause_hint=(
                        f"磁碟總吞吐量持續達 {tick.disk_throughput_mb_s:.1f} MB/s，"
                        "可能為大型檔案備份、解壓或掃描作業。"
                    ),
                    db=db,
                    new_events=new_events,
                )
        else:
            streak_c_io.reset()
            closed_count += self._close_key("RULE_C_IO")

        # --- Rule D: Thermal throttling / power lock (WARNING) ---
        streak_d = self._get_streak("RULE_D")
        if (
            sys_m.power_plugged == 1
            and sys_m.cpu_total_pct >= 15.0
            and sys_m.cpu_perf_pct is not None
            and sys_m.cpu_perf_pct < 50.0
        ):
            if streak_d.hit(ts) >= 3:
                self._activate_or_update(
                    key="RULE_D",
                    rule=RULE_D_THROTTLING,
                    severity="WARNING",
                    start_time=streak_d.start_time or ts,
                    end_time=ts,
                    cpu_sample=sys_m.cpu_total_pct,
                    top_pid=None,
                    top_process_name=None,
                    top_cmdline=None,
                    affected_cores_json=None,
                    evidence={
                        "cpu_perf_pct": sys_m.cpu_perf_pct,
                        "cpu_total_pct": sys_m.cpu_total_pct,
                        "power_plugged": sys_m.power_plugged,
                    },
                    root_cause_hint=(
                        "疑似 CPU 過熱降頻或電源鎖頻（如散熱不良或變壓器供電異常），"
                        f"插電/桌機模式下實際效能僅 {sys_m.cpu_perf_pct:.1f}%。"
                    ),
                    db=db,
                    new_events=new_events,
                )
        else:
            streak_d.reset()
            closed_count += self._close_key("RULE_D")

        # --- Rule E1: Disk busy >= 85% OR (latency > 50 ms AND avg_queue >= 2) ---
        max_lat_ms = max(
            sys_m.disk_avg_read_ms or 0.0, sys_m.disk_avg_write_ms or 0.0
        )
        e1_hit = (
            (sys_m.disk_busy_pct is not None and sys_m.disk_busy_pct >= 85.0)
            or (
                max_lat_ms > 50.0
                and (sys_m.disk_avg_queue_len or 0.0) >= 2.0
            )
        )
        streak_e1 = self._get_streak("RULE_E_IO")
        if e1_hit:
            if streak_e1.hit(ts) >= 3:
                severity_e = (
                    "CRITICAL"
                    if (
                        (sys_m.disk_busy_pct or 0.0) >= 95.0
                        or max_lat_ms > 100.0
                    )
                    else "WARNING"
                )
                top_iops = _top_iops_offenders(procs, 5)
                top_io_item = top_iops[0] if top_iops else None
                self._activate_or_update(
                    key="RULE_E_IO",
                    rule=RULE_E_DISK_LATENCY,
                    severity=severity_e,
                    start_time=streak_e1.start_time or ts,
                    end_time=ts,
                    cpu_sample=sys_m.cpu_total_pct,
                    top_pid=top_io_item["pid"] if top_io_item else None,
                    top_process_name=top_io_item["name"] if top_io_item else None,
                    top_cmdline=top_io_item["cmdline"] if top_io_item else None,
                    affected_cores_json=None,
                    evidence={
                        "disk_busy_pct": sys_m.disk_busy_pct,
                        "avg_read_ms": sys_m.disk_avg_read_ms,
                        "avg_write_ms": sys_m.disk_avg_write_ms,
                        "avg_queue_len": sys_m.disk_avg_queue_len,
                        "throughput_mb_s": tick.disk_throughput_mb_s,
                        "sys_drive_free_pct": sys_m.sys_drive_free_pct,
                        "top_offenders_by_iops": top_iops,
                    },
                    root_cause_hint=(
                        f"硬碟高忙碌/高延遲（忙碌 {sys_m.disk_busy_pct or 0:.1f}%、"
                        f"延遲 {max_lat_ms:.1f} ms、平均佇列 {sys_m.disk_avg_queue_len or 0:.2f}、"
                        f"吞吐 {tick.disk_throughput_mb_s:.1f} MB/s），"
                        "屬典型 4K 小檔隨機讀寫阻塞，請依 IOPS 排行排查。"
                    ),
                    db=db,
                    new_events=new_events,
                )
        else:
            streak_e1.reset()
            closed_count += self._close_key("RULE_E_IO")

        # --- Rule E2: System drive free space < 10% (CRITICAL) ---
        if (
            sys_m.sys_drive_free_pct is not None
            and sys_m.sys_drive_free_pct < 10.0
        ):
            self._activate_or_update(
                key="RULE_E_SPACE",
                rule=RULE_E_DISK_LATENCY,
                severity="CRITICAL",
                start_time=ts,
                end_time=ts,
                cpu_sample=sys_m.cpu_total_pct,
                top_pid=None,
                top_process_name=None,
                top_cmdline=None,
                affected_cores_json=None,
                evidence={"sys_drive_free_pct": sys_m.sys_drive_free_pct},
                root_cause_hint=(
                    f"系統碟剩餘空間僅 {sys_m.sys_drive_free_pct:.1f}% (<10%)，"
                    "可能造成 SSD 寫入放大與系統明顯掉速。"
                ),
                db=db,
                new_events=new_events,
            )
        else:
            closed_count += self._close_key("RULE_E_SPACE")

        # --- Rule F1: DPC + ISR >= 10% for >= 3 consecutive ticks (WARNING) ---
        dpc_isr = (sys_m.cpu_interrupt_pct or 0.0) + (sys_m.cpu_dpc_pct or 0.0)
        streak_f1 = self._get_streak("RULE_F_DPC")
        if dpc_isr >= 10.0:
            if streak_f1.hit(ts) >= 3:
                self._activate_or_update(
                    key="RULE_F_DPC",
                    rule=RULE_F_DPC_ISR,
                    severity="WARNING",
                    start_time=streak_f1.start_time or ts,
                    end_time=ts,
                    cpu_sample=sys_m.cpu_total_pct,
                    top_pid=None,
                    top_process_name=None,
                    top_cmdline=None,
                    affected_cores_json=None,
                    evidence={
                        "cpu_interrupt_pct": sys_m.cpu_interrupt_pct,
                        "cpu_dpc_pct": sys_m.cpu_dpc_pct,
                        "dpc_isr_total_pct": round(dpc_isr, 2),
                        "timer_jitter_ms": sys_m.timer_jitter_ms,
                        "hung_window_detected": sys_m.hung_window_detected,
                        "unattributed_cpu_pct": tick.unattributed_cpu_pct,
                    },
                    root_cause_hint=(
                        f"核心中斷 (ISR+DPC) 達 {dpc_isr:.1f}%，疑似驅動程式或"
                        "防毒／DLP 微過濾層延遲（建議排查網卡、USB 擴充座、顯卡驅動）。"
                    ),
                    db=db,
                    new_events=new_events,
                )
        else:
            streak_f1.reset()
            closed_count += self._close_key("RULE_F_DPC")

        # --- Rule F2: Sustained hung window or timer_jitter > 1500 ms (WARNING) ---
        f2_hit = sys_m.hung_window_detected == 1 or (
            sys_m.timer_jitter_ms is not None and sys_m.timer_jitter_ms > 1500
        )
        streak_f2 = self._get_streak("RULE_F_JITTER")
        if f2_hit:
            if streak_f2.hit(ts) >= 2:
                self._activate_or_update(
                    key="RULE_F_JITTER",
                    rule=RULE_F_DPC_ISR,
                    severity="WARNING",
                    start_time=streak_f2.start_time or ts,
                    end_time=ts,
                    cpu_sample=sys_m.cpu_total_pct,
                    top_pid=None,
                    top_process_name=None,
                    top_cmdline=None,
                    affected_cores_json=None,
                    evidence={
                        "cpu_interrupt_pct": sys_m.cpu_interrupt_pct,
                        "cpu_dpc_pct": sys_m.cpu_dpc_pct,
                        "timer_jitter_ms": sys_m.timer_jitter_ms,
                        "hung_window_detected": sys_m.hung_window_detected,
                        "unattributed_cpu_pct": tick.unattributed_cpu_pct,
                    },
                    root_cause_hint=(
                        "連續偵測到前景視窗無回應或排程喚醒抖動超過 1500 ms，"
                        "系統可能遭遇核心阻塞或UI執行緒卡頓。"
                    ),
                    db=db,
                    new_events=new_events,
                )
        else:
            streak_f2.reset()
            closed_count += self._close_key("RULE_F_JITTER")

        # --- Rule G: Optional GPU & VRAM bottleneck (INFO) ---
        streak_g = self._get_streak("RULE_G")
        if sys_m.gpu_total_pct is not None and sys_m.gpu_total_pct >= 85.0:
            if streak_g.hit(ts) >= 3:
                top_gpu = _top_gpu_offenders(procs, 5)
                top_g = top_gpu[0] if top_gpu else None
                self._activate_or_update(
                    key="RULE_G",
                    rule=RULE_G_GPU_BOTTLENECK,
                    severity="INFO",
                    start_time=streak_g.start_time or ts,
                    end_time=ts,
                    cpu_sample=sys_m.cpu_total_pct,
                    top_pid=top_g["pid"] if top_g else None,
                    top_process_name=top_g["name"] if top_g else None,
                    top_cmdline=None,
                    affected_cores_json=None,
                    evidence={
                        "gpu_total_pct": sys_m.gpu_total_pct,
                        "top_gpu_processes": top_gpu,
                    },
                    root_cause_hint=(
                        f"GPU 總負載達 {sys_m.gpu_total_pct:.1f}% (>=85%)，"
                        "請檢查視訊會議畫面分享、瀏覽器硬體加速或顯卡渲染程式。"
                    ),
                    db=db,
                    new_events=new_events,
                )
        else:
            streak_g.reset()
            closed_count += self._close_key("RULE_G")

        return EvaluationResult(
            new_events=new_events,
            active_rules=self.active_rules,
            has_active_anomaly=self.has_active_anomaly,
            closed_event_count=closed_count,
        )
