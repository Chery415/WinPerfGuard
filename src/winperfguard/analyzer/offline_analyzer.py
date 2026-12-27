"""Comprehensive offline root-cause analyzer producing ``ReportPayload v1.3``."""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
import json
import sqlite3
import time
from typing import Any

from winperfguard.config import AppConfig
from winperfguard.exporter.base import (
    AnalysisWindow,
    ExecutiveKpis,
    GapRecord,
    HostProfile,
    IncidentSummary,
    ProcessSummaryItem,
    ReportPayload,
    SessionSummary,
    TimelinePoint,
    format_iso,
    percentile,
    safe_div,
)
from winperfguard.storage.db import MetricsDatabase

MIB = 1024 * 1024


@dataclass
class _ProcAgg:
    boot_session_id: int
    pid: int
    create_time: float
    ppid: int | None
    parent_name: str | None
    name: str
    exe_path: str | None
    cmdline: str | None
    username: str | None
    access_status: str
    sample_count: int = 0
    cpu_sum: float = 0.0
    cpu_peak: float = 0.0
    rss_sum: float = 0.0
    rss_peak: float = 0.0
    read_ops: int = 0
    write_ops: int = 0
    io_bytes: int = 0
    gpu_peak: float | None = None
    gpu_shared_peak_bytes: int | None = None


def _row_get(row: sqlite3.Row, col: str, default: Any = None) -> Any:
    try:
        return row[col]
    except (IndexError, KeyError):
        return default


def _parse_json_safe(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


def _build_parent_chain(
    pid: int,
    create_time: float,
    ppid: int | None,
    name: str,
    pid_candidates: dict[int, list[tuple[float, int | None, str]]],
    max_depth: int = 8,
) -> list[str]:
    """Build root-to-leaf parent chain verifying ``parent.create_time <= child.create_time``."""
    chain = [f"{name}({pid})"]
    visited_pids = {pid}
    curr_ppid = ppid
    curr_ct = create_time
    depth = 0

    while curr_ppid and curr_ppid > 0 and depth < max_depth:
        if curr_ppid in visited_pids:
            break
        candidates = pid_candidates.get(curr_ppid)
        if not candidates:
            chain.append(f"EXITED_PARENT({curr_ppid})")
            break

        # Choose the most recent candidate started at or before the child.
        valid = [c for c in candidates if c[0] == 0.0 or curr_ct == 0.0 or c[0] <= curr_ct]
        if not valid:
            chain.append(f"EXITED_PARENT({curr_ppid})")
            break

        parent_ct, next_ppid, p_name = max(valid, key=lambda c: c[0])
        visited_pids.add(curr_ppid)
        chain.append(f"{p_name or 'unknown'}({curr_ppid})")
        curr_ppid = next_ppid
        curr_ct = parent_ct
        depth += 1

    chain.reverse()
    return chain


def _detect_sessions_and_gaps(
    sys_rows: list[sqlite3.Row],
    proc_rows: list[sqlite3.Row],
    sampling_interval_sec: int,
) -> tuple[list[int], list[GapRecord], int]:
    """Assign each ``system_metrics`` row a ``boot_session_id`` and detect gaps/reboots."""
    if not sys_rows:
        return [], [], 0

    # Pre-index minimum process create_time per timestamp for legacy DB fallback (boot_time IS NULL).
    min_ct_by_ts: dict[int, float] = {}
    for pr in proc_rows:
        ts = int(pr["timestamp"])
        ct = float(pr["create_time"] or 0.0)
        if ct <= 0.0:
            continue
        prev = min_ct_by_ts.get(ts)
        if prev is None or ct < prev:
            min_ct_by_ts[ts] = ct

    gap_threshold = max(30, 3 * max(1, int(sampling_interval_sec)))
    session_ids: list[int] = [1]
    gaps: list[GapRecord] = []
    curr_session = 1

    for i in range(1, len(sys_rows)):
        prev_r = sys_rows[i - 1]
        curr_r = sys_rows[i]
        prev_ts = int(prev_r["timestamp"])
        curr_ts = int(curr_r["timestamp"])
        dt = max(0, curr_ts - prev_ts)

        prev_bt = _row_get(prev_r, "boot_time")
        curr_bt = _row_get(curr_r, "boot_time")
        is_reboot = False
        reason = "TIMESTAMP_GAP"

        if prev_bt is not None and curr_bt is not None:
            if abs(int(curr_bt) - int(prev_bt)) > 5:
                is_reboot = True
                reason = "BOOT_TIME_CHANGED"
        elif dt > gap_threshold and curr_r["marker_flag"] == "APP_START":
            curr_min_ct = min_ct_by_ts.get(curr_ts)
            if curr_min_ct is not None and curr_min_ct > prev_ts:
                is_reboot = True
                reason = "APP_START_AFTER_GAP"

        is_wake = curr_r["marker_flag"] == "SYSTEM_WAKE"
        if is_reboot:
            curr_session += 1

        if is_reboot or dt > gap_threshold or is_wake:
            if not is_reboot and is_wake:
                reason = "SYSTEM_WAKE"
            gaps.append(
                GapRecord(
                    start_iso=format_iso(prev_ts),
                    end_iso=format_iso(curr_ts),
                    duration_sec=dt,
                    is_reboot=is_reboot,
                    reason=reason,
                )
            )
        session_ids.append(curr_session)

    reboot_count = sum(1 for g in gaps if g.is_reboot)
    return session_ids, gaps, reboot_count


def _build_session_summaries(
    sys_rows: list[sqlite3.Row],
    session_ids: list[int],
    anomaly_rows: list[sqlite3.Row],
) -> list[SessionSummary]:
    """Segment metrics by contiguous ``(boot_session_id, power_mode)``."""
    non_wake_pairs = [
        (r, sid)
        for r, sid in zip(sys_rows, session_ids)
        if r["marker_flag"] != "SYSTEM_WAKE"
    ]
    if not non_wake_pairs:
        return []

    def _power_label(val: Any) -> str:
        if val is None:
            return "UNKNOWN"
        return "AC_OR_DESKTOP" if int(val) == 1 else "BATTERY"

    segments: list[tuple[int, str, list[sqlite3.Row]]] = []
    for r, sid in non_wake_pairs:
        pwr = _power_label(r["power_plugged"])
        if not segments or segments[-1][0] != sid or segments[-1][1] != pwr:
            segments.append((sid, pwr, [r]))
        else:
            segments[-1][2].append(r)

    summaries: list[SessionSummary] = []
    for idx, (boot_sid, pwr, rows) in enumerate(segments, start=1):
        s_ts = int(rows[0]["timestamp"])
        e_ts = int(rows[-1]["timestamp"])
        cpus = [float(r["cpu_total_pct"] or 0.0) for r in rows]
        mems = [float(r["mem_pct"] or 0.0) for r in rows]
        perfs = [
            float(r["cpu_perf_pct"])
            for r in rows
            if r["cpu_perf_pct"] is not None
        ]
        inc_cnt = sum(
            1
            for ev in anomaly_rows
            if int(ev["end_time"]) >= s_ts and int(ev["start_time"]) <= e_ts
        )
        summaries.append(
            SessionSummary(
                session_id=idx,
                boot_session_id=boot_sid,
                power_source=pwr,
                start_iso=format_iso(s_ts),
                end_iso=format_iso(e_ts),
                sample_count=len(rows),
                avg_total_cpu_pct=round(safe_div(sum(cpus), len(cpus)), 2),
                peak_total_cpu_pct=round(max(cpus), 2) if cpus else 0.0,
                avg_mem_pct=round(safe_div(sum(mems), len(mems)), 2),
                peak_mem_pct=round(max(mems), 2) if mems else 0.0,
                min_cpu_perf_pct=round(min(perfs), 2) if perfs else None,
                incident_count=inc_cnt,
            )
        )
    return summaries


def _build_recommendations(
    kpis: ExecutiveKpis,
    incidents: list[IncidentSummary],
) -> list[str]:
    triggered = {inc.rule for inc in incidents}
    recs: list[str] = []

    if "RULE_A_MULTI_CORE" in triggered:
        recs.append(
            "【多核滿載】建議檢查 Top CPU 子程式與其父行程鏈，確認是否為編譯、腳本批次、"
            "瀏覽器分頁或開發工具衍生過多並行子進程。"
        )
    if "RULE_B_SINGLE_PROC" in triggered:
        recs.append(
            "【單程高佔】針對長時間 ≥ 1 核佔用之單一程式，依 User/Sys 佔比排查："
            "User 偏高請檢查運算迴圈或卡死腳本；Sys 偏高請檢查檔案鎖或防毒即時掃描競爭。"
        )
    if "RULE_C_MEM_LEAK" in triggered:
        recs.append(
            "【記憶體／大流量】觀察到記憶體持續顯著攀升或高磁碟吞吐量，"
            "建議重啟可疑長駐程式並確認是否有大型備份、索引或壓縮排程正在背景執行。"
        )
    if "RULE_D_THROTTLING" in triggered:
        recs.append(
            "【過熱降頻／電源鎖頻】插電／桌機模式下 CPU 實際效能低於 50%，"
            "建議檢查散熱風扇／灰塵、電源計畫（平衡／高效能）及變壓器供電瓦數是否正常。"
        )
    if "RULE_E_DISK_LATENCY" in triggered:
        recs.append(
            "【硬碟高延遲／低空間】屬典型 4K 小檔隨機讀寫阻塞，請依 IOPS 排行與流量排行排查"
            "（如 SearchIndexer、防毒掃描、IDE 索引），並維持系統碟剩餘空間 ≥ 15%。"
        )
    if "RULE_F_DPC_ISR" in triggered:
        recs.append(
            "【核心 DPC／ISR 中斷】症狀指向核心層驅動程式或企業防毒／DLP 微過濾層延遲；"
            "建議回報發生時段予 IT，排查近期更新之網卡、USB 擴充座、顯卡驅動或安全代理。"
        )
    if "RULE_G_GPU_BOTTLENECK" in triggered:
        recs.append(
            "【GPU／VRAM 瓶頸】高 GPU 負載時段建議檢查視訊會議畫面分享、"
            "瀏覽器硬體加速設定或顯卡驅動版本。"
        )
    free_pct = kpis.min_sys_drive_free_pct
    if free_pct is None:
        free_pct = kpis.sys_drive_free_pct
    if (
        free_pct is not None
        and free_pct < 15.0
        and "RULE_E_DISK_LATENCY" not in triggered
    ):
        recs.append(
            f"【預防提醒】系統碟最低剩餘空間為 {free_pct:.1f}%，建議清理暫存檔以避免 SSD 掉速。"
        )
    if not recs:
        recs.append(
            "【整體健康】分析區間內未觸發規則 A–G 異常事件，系統 CPU、記憶體、降頻、硬碟延遲與中斷指標皆位於正常範圍。"
        )
    return recs


class OfflineAnalyzer:
    """Aggregates raw SQLite metrics into a structured ``ReportPayload v1.3``."""

    def analyze(
        self,
        db: MetricsDatabase,
        start_ts: int,
        end_ts: int,
        *,
        config: AppConfig | None = None,
    ) -> ReportPayload:
        cfg = config or AppConfig()
        sys_rows = db.query_system_metrics(start_ts, end_ts)
        proc_rows = db.query_process_metrics_full(start_ts, end_ts)
        anomaly_rows = db.query_anomaly_events(start_ts, end_ts)

        logical_cores = 12
        for row in sys_rows:
            cores_list = _parse_json_safe(row["cpu_per_core_json"], [])
            if isinstance(cores_list, list) and len(cores_list) > 0:
                logical_cores = len(cores_list)
                break

        # Detect power source classification
        plugged_vals = [
            int(r["power_plugged"])
            for r in sys_rows
            if r["power_plugged"] is not None
        ]
        if not plugged_vals or all(v == 1 for v in plugged_vals):
            power_source = "AC_OR_DESKTOP"
        elif all(v == 0 for v in plugged_vals):
            power_source = "BATTERY"
        else:
            power_source = "MIXED"

        # BUG-02 & BUG-06: Detect boot sessions, timestamp gaps, and reboots
        sys_timestamps = [int(r["timestamp"]) for r in sys_rows]
        session_ids, gaps, reboot_count = _detect_sessions_and_gaps(
            sys_rows, proc_rows, cfg.sampling_interval_sec
        )
        wake_gaps = len(gaps)
        non_wake_sys = [r for r in sys_rows if r["marker_flag"] != "SYSTEM_WAKE"]
        window_total_samples = len(non_wake_sys)

        def _boot_session_for_ts(ts: int) -> int:
            if not sys_timestamps:
                return 1
            idx = bisect_right(sys_timestamps, ts) - 1
            if idx < 0:
                return session_ids[0]
            return session_ids[idx]

        # Pre-index per-process rows by (boot_session_id, pid, create_time)
        proc_cpu_sum_by_ts: dict[int, float] = defaultdict(float)
        agg_map: dict[tuple[int, int, float], _ProcAgg] = {}
        session_pid_candidates: dict[int, dict[int, list[tuple[float, int | None, str]]]] = defaultdict(
            lambda: defaultdict(list)
        )
        seen_candidate_keys: set[tuple[int, int, float]] = set()
        denied_proc_count = 0
        proc_rows_with_session: list[tuple[int, int, sqlite3.Row]] = []

        for r in proc_rows:
            ts = int(r["timestamp"])
            pid = int(r["pid"])
            create_time = float(r["create_time"] or 0.0)
            boot_sid = _boot_session_for_ts(ts)
            proc_rows_with_session.append((boot_sid, ts, r))

            cpu_pct = max(0.0, float(r["cpu_pct"] or 0.0))
            proc_cpu_sum_by_ts[ts] += cpu_pct

            ppid = int(r["ppid"]) if r["ppid"] is not None else None
            name = str(r["name"] or "")
            key = (boot_sid, pid, create_time)

            if key not in seen_candidate_keys:
                seen_candidate_keys.add(key)
                session_pid_candidates[boot_sid][pid].append((create_time, ppid, name))

            agg = agg_map.get(key)
            if agg is None:
                agg = _ProcAgg(
                    boot_session_id=boot_sid,
                    pid=pid,
                    create_time=create_time,
                    ppid=ppid,
                    parent_name=r["parent_name"],
                    name=name,
                    exe_path=r["exe_path"],
                    cmdline=r["cmdline"],
                    username=r["username"],
                    access_status=str(r["access_status"] or "OK"),
                )
                agg_map[key] = agg
            elif agg.parent_name is None and r["parent_name"]:
                agg.parent_name = r["parent_name"]

            agg.sample_count += 1
            agg.cpu_sum += cpu_pct
            if cpu_pct > agg.cpu_peak:
                agg.cpu_peak = cpu_pct

            rss = max(0.0, float(r["rss_bytes"] or 0))
            agg.rss_sum += rss
            if rss > agg.rss_peak:
                agg.rss_peak = rss

            # NOTE (BUG-01): process_metrics.io_* columns are already per-tick non-negative
            # deltas computed at collection time by ProcessCollector.non_negative_delta().
            # Guard with max(0, ...) and sum directly without double-diffing.
            r_ops = max(0, int(r["io_read_count"] or 0))
            w_ops = max(0, int(r["io_write_count"] or 0))
            r_bytes = max(0, int(r["io_read_bytes"] or 0))
            w_bytes = max(0, int(r["io_write_bytes"] or 0))
            agg.read_ops += r_ops
            agg.write_ops += w_ops
            agg.io_bytes += r_bytes + w_bytes

            gpu_pct = r["gpu_pct"]
            if gpu_pct is not None:
                gf = float(gpu_pct)
                agg.gpu_peak = gf if agg.gpu_peak is None else max(agg.gpu_peak, gf)

            gpu_mem = r["gpu_shared_mem_bytes"]
            if gpu_mem is not None:
                gm = int(gpu_mem)
                agg.gpu_shared_peak_bytes = (
                    gm
                    if agg.gpu_shared_peak_bytes is None
                    else max(agg.gpu_shared_peak_bytes, gm)
                )

        # Build ProcessSummaryItem list with unambiguous v1.3 metrics
        summaries: list[ProcessSummaryItem] = []
        interval_sec = max(1, int(cfg.sampling_interval_sec))
        for agg in agg_map.values():
            if agg.access_status in {"PARTIAL_DENIED", "DENIED"}:
                denied_proc_count += 1
            active_avg_cpu = safe_div(agg.cpu_sum, agg.sample_count)
            window_avg_cpu = safe_div(agg.cpu_sum, window_total_samples)
            active_equiv_cores = active_avg_cpu / 100.0
            window_whole_pct = window_avg_cpu / max(1, logical_cores)
            peak_whole_pct = agg.cpu_peak / max(1, logical_cores)

            total_ops = agg.read_ops + agg.write_ops
            active_dur_sec = max(interval_sec, agg.sample_count * interval_sec)
            avg_iops = safe_div(total_ops, active_dur_sec)
            total_io_mb = agg.io_bytes / float(MIB)
            avg_bytes_per_op = safe_div(agg.io_bytes, total_ops)

            create_iso = format_iso(agg.create_time) if agg.create_time >= 86400 else ""
            chain = _build_parent_chain(
                agg.pid,
                agg.create_time,
                agg.ppid,
                agg.name,
                session_pid_candidates[agg.boot_session_id],
            )
            summaries.append(
                ProcessSummaryItem(
                    pid=agg.pid,
                    ppid=agg.ppid,
                    parent_name=agg.parent_name,
                    name=agg.name,
                    exe_path=agg.exe_path,
                    cmdline=agg.cmdline,
                    username=agg.username,
                    access_status=agg.access_status,
                    sample_count=agg.sample_count,
                    avg_cpu_pct=round(active_avg_cpu, 2),
                    peak_cpu_pct=round(agg.cpu_peak, 2),
                    cumulative_cpu_pct=round(agg.cpu_sum, 2),
                    equiv_cores_avg=round(active_equiv_cores, 3),
                    whole_machine_pct_avg=round(window_whole_pct, 2),
                    peak_rss_mb=round(agg.rss_peak / MIB, 1),
                    avg_rss_mb=round(safe_div(agg.rss_sum, agg.sample_count) / MIB, 1),
                    total_iops=total_ops,
                    total_read_iops=agg.read_ops,
                    total_write_iops=agg.write_ops,
                    total_io_mb=round(total_io_mb, 2),
                    peak_gpu_pct=(
                        round(agg.gpu_peak, 2) if agg.gpu_peak is not None else None
                    ),
                    peak_gpu_shared_mb=(
                        round(agg.gpu_shared_peak_bytes / MIB, 1)
                        if agg.gpu_shared_peak_bytes is not None
                        else None
                    ),
                    parent_chain=chain,
                    boot_session_id=agg.boot_session_id,
                    create_time_iso=create_iso,
                    samples_seen=agg.sample_count,
                    window_total_samples=window_total_samples,
                    active_equiv_cores_avg=round(active_equiv_cores, 3),
                    peak_single_core_pct=round(agg.cpu_peak, 2),
                    peak_whole_machine_pct=round(peak_whole_pct, 2),
                    total_io_ops=total_ops,
                    total_read_ops=agg.read_ops,
                    total_write_ops=agg.write_ops,
                    avg_iops=round(avg_iops, 2),
                    avg_bytes_per_op=round(avg_bytes_per_op, 1),
                )
            )

        top_10_cpu = sorted(
            summaries, key=lambda x: x.cumulative_cpu_pct, reverse=True
        )[:10]
        top_10_iops = sorted(
            [s for s in summaries if s.total_io_ops > 0],
            key=lambda x: x.total_io_ops,
            reverse=True,
        )[:10]
        top_10_io_bytes = sorted(
            [s for s in summaries if s.total_io_mb > 0],
            key=lambda x: x.total_io_mb,
            reverse=True,
        )[:10]
        top_10_mem = sorted(
            summaries, key=lambda x: x.peak_rss_mb, reverse=True
        )[:10]

        # Build timeline & KPIs
        timeline: list[TimelinePoint] = []
        cpu_vals: list[float] = []
        mem_vals: list[float] = []
        swap_vals: list[float] = []
        perf_vals: list[float] = []
        perf_ac_vals: list[float] = []
        disk_busy_vals: list[float] = []
        disk_lat_vals: list[float] = []
        disk_q_vals: list[float] = []
        dpc_isr_vals: list[float] = []
        jitter_vals: list[int] = []
        gpu_vals: list[float] = []
        unattr_vals: list[float] = []
        free_pct_vals: list[float] = []
        max_cores_over_90 = 0
        hung_count = 0

        for r in sys_rows:
            ts = int(r["timestamp"])
            per_core = [
                float(x) for x in _parse_json_safe(r["cpu_per_core_json"], [])
            ]
            lat_ms: float | None = None
            if r["disk_avg_read_ms"] is not None or r["disk_avg_write_ms"] is not None:
                lat_ms = max(
                    float(r["disk_avg_read_ms"] or 0.0),
                    float(r["disk_avg_write_ms"] or 0.0),
                )
            dpc_isr: float | None = None
            if r["cpu_interrupt_pct"] is not None or r["cpu_dpc_pct"] is not None:
                dpc_isr = float(r["cpu_interrupt_pct"] or 0.0) + float(
                    r["cpu_dpc_pct"] or 0.0
                )

            timeline.append(
                TimelinePoint(
                    ts=ts,
                    iso=format_iso(ts),
                    cpu_total_pct=float(r["cpu_total_pct"]),
                    per_core=per_core,
                    cpu_perf_pct=(
                        float(r["cpu_perf_pct"])
                        if r["cpu_perf_pct"] is not None
                        else None
                    ),
                    mem_pct=float(r["mem_pct"]),
                    disk_busy_pct=(
                        float(r["disk_busy_pct"])
                        if r["disk_busy_pct"] is not None
                        else None
                    ),
                    disk_latency_ms=lat_ms,
                    disk_avg_queue_len=(
                        float(r["disk_avg_queue_len"])
                        if r["disk_avg_queue_len"] is not None
                        else None
                    ),
                    dpc_isr_pct=dpc_isr,
                    gpu_total_pct=(
                        float(r["gpu_total_pct"])
                        if r["gpu_total_pct"] is not None
                        else None
                    ),
                    marker_flag=r["marker_flag"],
                )
            )

        for r in non_wake_sys:
            ts = int(r["timestamp"])
            cpu_tot = float(r["cpu_total_pct"])
            cpu_vals.append(cpu_tot)
            mem_vals.append(float(r["mem_pct"]))
            swap_vals.append(float(r["swap_pct"]))
            max_cores_over_90 = max(
                max_cores_over_90, int(r["cores_over_90_count"] or 0)
            )
            hung_count += int(r["hung_window_detected"] or 0)

            proc_sum = proc_cpu_sum_by_ts.get(ts, 0.0)
            unattr_vals.append(max(0.0, cpu_tot - proc_sum / max(1, logical_cores)))

            if r["cpu_perf_pct"] is not None:
                pf = float(r["cpu_perf_pct"])
                perf_vals.append(pf)
                if r["power_plugged"] == 1:
                    perf_ac_vals.append(pf)
            if r["disk_busy_pct"] is not None:
                disk_busy_vals.append(float(r["disk_busy_pct"]))
            if r["disk_avg_read_ms"] is not None or r["disk_avg_write_ms"] is not None:
                disk_lat_vals.append(
                    max(
                        float(r["disk_avg_read_ms"] or 0.0),
                        float(r["disk_avg_write_ms"] or 0.0),
                    )
                )
            if r["disk_avg_queue_len"] is not None:
                disk_q_vals.append(float(r["disk_avg_queue_len"]))
            if r["cpu_interrupt_pct"] is not None or r["cpu_dpc_pct"] is not None:
                dpc_isr_vals.append(
                    float(r["cpu_interrupt_pct"] or 0.0)
                    + float(r["cpu_dpc_pct"] or 0.0)
                )
            if r["timer_jitter_ms"] is not None:
                jitter_vals.append(int(r["timer_jitter_ms"]))
            if r["gpu_total_pct"] is not None:
                gpu_vals.append(float(r["gpu_total_pct"]))
            if r["sys_drive_free_pct"] is not None:
                free_pct_vals.append(float(r["sys_drive_free_pct"]))

        p95_lat = percentile(disk_lat_vals, 95.0)
        min_free_pct = min(free_pct_vals) if free_pct_vals else None
        kpis = ExecutiveKpis(
            avg_total_cpu_pct=round(safe_div(sum(cpu_vals), len(cpu_vals)), 2),
            peak_total_cpu_pct=round(max(cpu_vals), 2) if cpu_vals else 0.0,
            max_simultaneous_cores_over_90=max_cores_over_90,
            unattributed_system_cpu_avg_pct=round(
                safe_div(sum(unattr_vals), len(unattr_vals)), 2
            ),
            unattributed_system_cpu_peak_pct=(
                round(max(unattr_vals), 2) if unattr_vals else 0.0
            ),
            min_cpu_perf_pct_on_ac=(
                round(min(perf_ac_vals), 2) if perf_ac_vals else None
            ),
            avg_cpu_perf_pct=(
                round(safe_div(sum(perf_vals), len(perf_vals)), 2)
                if perf_vals
                else None
            ),
            avg_mem_pct=round(safe_div(sum(mem_vals), len(mem_vals)), 2),
            peak_mem_pct=round(max(mem_vals), 2) if mem_vals else 0.0,
            peak_swap_pct=round(max(swap_vals), 2) if swap_vals else 0.0,
            p95_disk_latency_ms=round(p95_lat, 2) if p95_lat is not None else None,
            max_disk_busy_pct=(
                round(max(disk_busy_vals), 2) if disk_busy_vals else None
            ),
            max_avg_disk_queue_len=(
                round(max(disk_q_vals), 2) if disk_q_vals else None
            ),
            max_dpc_isr_pct=round(max(dpc_isr_vals), 2) if dpc_isr_vals else None,
            avg_dpc_isr_pct=(
                round(safe_div(sum(dpc_isr_vals), len(dpc_isr_vals)), 2)
                if dpc_isr_vals
                else None
            ),
            sys_drive_free_pct=(
                round(min_free_pct, 2) if min_free_pct is not None else None
            ),
            min_sys_drive_free_pct=(
                round(min_free_pct, 2) if min_free_pct is not None else None
            ),
            max_timer_jitter_ms=max(jitter_vals) if jitter_vals else None,
            hung_window_count=hung_count,
            max_gpu_total_pct=round(max(gpu_vals), 2) if gpu_vals else None,
        )

        # Build session summaries when rebooted or mixed power mode
        session_summaries = (
            _build_session_summaries(sys_rows, session_ids, anomaly_rows)
            if (reboot_count > 0 or power_source == "MIXED")
            else []
        )

        # Helper to resolve target_process from agg_map or DB process_catalog
        def _resolve_target_process(
            top_pid: int | None, boot_sid: int
        ) -> dict[str, Any] | None:
            if top_pid is None:
                return None
            # Prefer matching boot_session_id, newest create_time
            matches = [
                a for a in agg_map.values() if a.pid == top_pid and a.boot_session_id == boot_sid
            ]
            if not matches:
                matches = [a for a in agg_map.values() if a.pid == top_pid]
            if matches:
                picked = max(matches, key=lambda a: a.create_time)
                return {
                    "pid": picked.pid,
                    "name": picked.name,
                    "exe_path": picked.exe_path,
                    "cmdline": picked.cmdline,
                    "access_status": picked.access_status,
                }
            # Fallback to DB catalog lookup for historical processes
            try:
                cat_row = db.connection.execute(
                    """
                    SELECT pid, name, exe_path, cmdline, access_status
                    FROM process_catalog
                    WHERE pid = ?
                    ORDER BY last_seen_ts DESC
                    LIMIT 1;
                    """,
                    (top_pid,),
                ).fetchone()
                if cat_row is not None:
                    return {
                        "pid": int(cat_row["pid"]),
                        "name": str(cat_row["name"] or ""),
                        "exe_path": cat_row["exe_path"],
                        "cmdline": cat_row["cmdline"],
                        "access_status": str(cat_row["access_status"] or "OK"),
                    }
            except sqlite3.Error:
                pass
            return None

        # Helper to compute real offenders inside an incident window
        def _compute_incident_offenders(
            ev_boot_sid: int, win_start: int, win_end: int
        ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
            per_proc: dict[tuple[int, float], dict[str, Any]] = {}
            for b_sid, p_ts, pr in proc_rows_with_session:
                if b_sid != ev_boot_sid:
                    continue
                if p_ts < win_start or p_ts > win_end:
                    continue
                pkey = (int(pr["pid"]), float(pr["create_time"] or 0.0))
                slot = per_proc.get(pkey)
                if slot is None:
                    slot = {
                        "pid": int(pr["pid"]),
                        "name": str(pr["name"] or ""),
                        "exe_path": pr["exe_path"],
                        "cmdline": pr["cmdline"],
                        "access_status": str(pr["access_status"] or "OK"),
                        "cpu_sum": 0.0,
                        "cpu_peak": 0.0,
                        "samples": 0,
                        "read_ops": 0,
                        "write_ops": 0,
                        "io_bytes": 0,
                    }
                    per_proc[pkey] = slot
                cpu_val = max(0.0, float(pr["cpu_pct"] or 0.0))
                slot["cpu_sum"] += cpu_val
                slot["cpu_peak"] = max(slot["cpu_peak"], cpu_val)
                slot["samples"] += 1
                slot["read_ops"] += max(0, int(pr["io_read_count"] or 0))
                slot["write_ops"] += max(0, int(pr["io_write_count"] or 0))
                slot["io_bytes"] += max(0, int(pr["io_read_bytes"] or 0)) + max(
                    0, int(pr["io_write_bytes"] or 0)
                )

            if not per_proc:
                return [], []

            cpu_ranked = sorted(
                per_proc.values(), key=lambda x: x["cpu_sum"], reverse=True
            )[:5]
            top_cpu_out = [
                {
                    "pid": item["pid"],
                    "name": item["name"],
                    "exe_path": item["exe_path"],
                    "cpu_single_core_pct": round(
                        safe_div(item["cpu_sum"], item["samples"]), 2
                    ),
                    "peak_single_core_pct": round(item["cpu_peak"], 2),
                    "cpu_whole_machine_pct": round(
                        safe_div(item["cpu_sum"], item["samples"])
                        / max(1, logical_cores),
                        2,
                    ),
                    "access_status": item["access_status"],
                }
                for item in cpu_ranked
                if item["cpu_sum"] > 0.0
            ]

            iops_ranked = sorted(
                [
                    item
                    for item in per_proc.values()
                    if (item["read_ops"] + item["write_ops"]) > 0
                ],
                key=lambda x: x["read_ops"] + x["write_ops"],
                reverse=True,
            )[:3]
            top_iops_out = [
                {
                    "pid": item["pid"],
                    "name": item["name"],
                    "exe_path": item["exe_path"],
                    "total_io_ops": item["read_ops"] + item["write_ops"],
                    "total_read_ops": item["read_ops"],
                    "total_write_ops": item["write_ops"],
                    "total_io_mb": round(item["io_bytes"] / MIB, 2),
                    "access_status": item["access_status"],
                }
                for item in iops_ranked
            ]
            return top_cpu_out, top_iops_out

        # Build Anomaly Incidents (BUG-08, BUG-09, BUG-11, BUG-14)
        incidents: list[IncidentSummary] = []
        for row in anomaly_rows:
            affected = _parse_json_safe(row["affected_cores_json"], [])
            evidence = _parse_json_safe(row["evidence_json"], {})
            if not isinstance(affected, list):
                affected = []
            if not isinstance(evidence, dict):
                evidence = {}

            inc_start_ts = int(row["start_time"])
            inc_end_ts = int(row["end_time"])
            started_before = inc_start_ts < start_ts
            ev_boot_sid = _boot_session_for_ts(max(start_ts, inc_start_ts))

            win_s = max(start_ts, inc_start_ts)
            win_e = min(end_ts, inc_end_ts)
            computed_cpu, computed_iops = _compute_incident_offenders(
                ev_boot_sid, win_s, win_e
            )

            # Standardize CPU offenders (single-core vs whole-machine explicit names)
            if computed_cpu:
                offenders_cpu = computed_cpu
            else:
                raw_cpu_list = evidence.get("top_offenders", [])
                offenders_cpu = []
                for item in raw_cpu_list[:5] if isinstance(raw_cpu_list, list) else []:
                    if not isinstance(item, dict):
                        continue
                    sc_pct = item.get("cpu_single_core_pct", item.get("cpu_pct"))
                    entry: dict[str, Any] = {
                        "pid": item.get("pid"),
                        "name": item.get("name"),
                        "exe_path": item.get("exe_path"),
                        "access_status": item.get("access_status", "OK"),
                    }
                    if sc_pct is not None:
                        sc_val = round(float(sc_pct), 2)
                        entry["cpu_single_core_pct"] = sc_val
                        entry["cpu_whole_machine_pct"] = round(
                            float(
                                item.get(
                                    "cpu_whole_machine_pct",
                                    sc_val / max(1, logical_cores),
                                )
                            ),
                            2,
                        )
                    offenders_cpu.append(entry)

            # Real IOPS offenders inside the incident window (never silently empty if data exists)
            if computed_iops:
                offenders_iops = computed_iops
            else:
                raw_iops_list = evidence.get("top_offenders_by_iops", [])
                offenders_iops = (
                    list(raw_iops_list[:3])
                    if isinstance(raw_iops_list, list)
                    else []
                )

            top_pid = int(row["top_pid"]) if row["top_pid"] is not None else None
            target_proc = evidence.get("target_process")
            if not isinstance(target_proc, dict):
                target_proc = _resolve_target_process(top_pid, ev_boot_sid)

            incidents.append(
                IncidentSummary(
                    event_id=int(row["event_id"]),
                    rule=str(row["rule_triggered"]),
                    severity=str(row["severity"]),
                    start_ts=inc_start_ts,
                    end_ts=inc_end_ts,
                    start_iso=format_iso(inc_start_ts),
                    end_iso=format_iso(inc_end_ts),
                    duration_sec=int(row["duration_sec"]),
                    affected_cores=[int(c) for c in affected],
                    evidence=evidence,
                    top_pid=top_pid,
                    top_process_name=row["top_process_name"],
                    top_cmdline=row["top_cmdline"],
                    peak_cpu_pct=(
                        round(float(row["peak_cpu_pct"]), 2)
                        if row["peak_cpu_pct"] is not None
                        else None
                    ),
                    avg_cpu_pct=(
                        round(float(row["avg_cpu_pct"]), 2)
                        if row["avg_cpu_pct"] is not None
                        else None
                    ),
                    top_offenders_by_iops=offenders_iops,
                    top_offenders_by_cpu=offenders_cpu,
                    offline_hint=str(row["root_cause_hint"] or ""),
                    started_before_window=started_before,
                    target_process=target_proc,
                )
            )

        # Unattributed CPU note
        if kpis.unattributed_system_cpu_avg_pct >= 5.0 or (
            denied_proc_count > 0
            and (kpis.max_dpc_isr_pct or 0.0) >= 8.0
        ):
            unattr_note = (
                f"未歸因系統 CPU 平均差額為 {kpis.unattributed_system_cpu_avg_pct:.1f}%"
                f"（峰值 {kpis.unattributed_system_cpu_peak_pct:.1f}%），"
                f"區間內共偵測到 {denied_proc_count} 個權限受限行程（PARTIAL_DENIED／DENIED）。"
                "此差額可能源於防毒掃描、EDR 安全代理、Windows Update 或核心中斷（DPC/ISR）等高權限背景服務。"
            )
        else:
            unattr_note = (
                f"未歸因系統 CPU 平均差額為 {kpis.unattributed_system_cpu_avg_pct:.1f}%"
                f"（峰值 {kpis.unattributed_system_cpu_peak_pct:.1f}%），"
                f"區間內有 {denied_proc_count} 個權限受限行程，屬於一般背景系統開銷範圍。"
            )

        recommendations = _build_recommendations(kpis, incidents)

        return ReportPayload(
            schema_version="1.3",
            generated_at_iso=format_iso(time.time()),
            host_profile=HostProfile(
                os="Windows 11",
                logical_cores=logical_cores,
                sampling_interval_sec=cfg.sampling_interval_sec,
                privilege_mode="STANDARD_USER",
                gpu_monitor_enabled=cfg.gpu_monitor_enabled,
                power_source=power_source,
            ),
            analysis_window=AnalysisWindow(
                start_ts=start_ts,
                end_ts=end_ts,
                start_iso=format_iso(start_ts),
                end_iso=format_iso(end_ts),
                total_samples=len(sys_rows),
                wake_gaps=wake_gaps,
                reboot_count=reboot_count,
                gaps=gaps,
            ),
            executive_kpis=kpis,
            anomaly_incidents=incidents,
            top_10_by_cpu=top_10_cpu,
            top_10_by_iops=top_10_iops,
            top_10_by_io_bytes=top_10_io_bytes,
            top_10_by_memory=top_10_mem,
            session_summaries=session_summaries,
            unattributed_cpu_note=unattr_note,
            recommendations=recommendations,
            timeline=timeline,
        )


def analyze_window(
    db: MetricsDatabase,
    start_ts: int,
    end_ts: int,
    *,
    config: AppConfig | None = None,
) -> ReportPayload:
    """Convenience wrapper for ``OfflineAnalyzer().analyze(...)``."""
    return OfflineAnalyzer().analyze(db, start_ts, end_ts, config=config)
