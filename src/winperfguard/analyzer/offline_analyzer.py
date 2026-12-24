"""Comprehensive offline root-cause analyzer producing ``ReportPayload v1.2``."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import json
import time
from typing import Any

from winperfguard.config import AppConfig
from winperfguard.exporter.base import (
    AnalysisWindow,
    ExecutiveKpis,
    HostProfile,
    IncidentSummary,
    ProcessSummaryItem,
    ReportPayload,
    TimelinePoint,
    format_iso,
    percentile,
    safe_div,
)
from winperfguard.storage.db import MetricsDatabase

MIB = 1024 * 1024


@dataclass
class _ProcAgg:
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
    read_iops: int = 0
    write_iops: int = 0
    io_bytes: int = 0
    gpu_peak: float | None = None
    gpu_shared_peak_bytes: int | None = None


def _build_parent_chain(
    pid: int,
    ppid: int | None,
    name: str,
    pid_info: dict[int, tuple[int | None, str]],
    max_depth: int = 8,
) -> list[str]:
    """Build root-to-leaf parent chain string list safely (cycle-protected)."""
    chain = [f"{name}({pid})"]
    visited = {pid}
    curr_ppid = ppid
    depth = 0
    while curr_ppid and curr_ppid not in visited and depth < max_depth:
        visited.add(curr_ppid)
        entry = pid_info.get(curr_ppid)
        if entry is None:
            chain.append(f"PID {curr_ppid}")
            break
        next_ppid, p_name = entry
        chain.append(f"{p_name or 'unknown'}({curr_ppid})")
        curr_ppid = next_ppid
        depth += 1
    chain.reverse()
    return chain


def _parse_json_safe(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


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
            "【記憶體／大流量】觀察到記憶體顯著攀升或高磁碟吞吐量，"
            "建議重啟可疑長駐程式並確認是否有大型備份、索引或壓縮排程正在背景執行。"
        )
    if "RULE_D_THROTTLING" in triggered:
        recs.append(
            "【過熱降頻／電源鎖頻】插電／桌機模式下 CPU 實際效能低於 50%，"
            "建議檢查散熱風扇／灰塵、電源計畫（平衡／高效能）及變壓器供電瓦數是否正常。"
        )
    if "RULE_E_DISK_LATENCY" in triggered:
        recs.append(
            "【硬碟高延遲／低空間】屬典型 4K 小檔隨機讀寫阻塞，請依 IOPS 排行排查"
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
    if (
        kpis.sys_drive_free_pct is not None
        and kpis.sys_drive_free_pct < 15.0
        and "RULE_E_DISK_LATENCY" not in triggered
    ):
        recs.append(
            f"【預防提醒】系統碟剩餘空間為 {kpis.sys_drive_free_pct:.1f}%，建議清理暫存檔以避免 SSD 掉速。"
        )
    if not recs:
        recs.append(
            "【整體健康】分析區間內未觸發規則 A–G 異常事件，系統 CPU、記憶體、降頻、硬碟延遲與中斷指標皆位於正常範圍。"
        )
    return recs


class OfflineAnalyzer:
    """Aggregates raw SQLite metrics into a structured ``ReportPayload v1.2``."""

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

        wake_gaps = sum(1 for r in sys_rows if r["marker_flag"] == "SYSTEM_WAKE")
        non_wake_sys = [r for r in sys_rows if r["marker_flag"] != "SYSTEM_WAKE"]

        # Aggregate processes by (pid, create_time) and track per-tick CPU sum
        proc_cpu_sum_by_ts: dict[int, float] = defaultdict(float)
        agg_map: dict[tuple[int, float], _ProcAgg] = {}
        pid_info: dict[int, tuple[int | None, str]] = {}
        denied_proc_count = 0

        for r in proc_rows:
            ts = int(r["timestamp"])
            pid = int(r["pid"])
            create_time = float(r["create_time"])
            cpu_pct = float(r["cpu_pct"] or 0.0)
            proc_cpu_sum_by_ts[ts] += cpu_pct

            ppid = int(r["ppid"]) if r["ppid"] is not None else None
            name = str(r["name"] or "")
            if pid not in pid_info:
                pid_info[pid] = (ppid, name)

            key = (pid, create_time)
            agg = agg_map.get(key)
            if agg is None:
                agg = _ProcAgg(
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

            rss = float(r["rss_bytes"] or 0)
            agg.rss_sum += rss
            if rss > agg.rss_peak:
                agg.rss_peak = rss

            agg.read_iops += int(r["io_read_count"] or 0)
            agg.write_iops += int(r["io_write_count"] or 0)
            agg.io_bytes += int(r["io_read_bytes"] or 0) + int(
                r["io_write_bytes"] or 0
            )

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

        # Build ProcessSummaryItem list
        summaries: list[ProcessSummaryItem] = []
        for agg in agg_map.values():
            if agg.access_status in {"PARTIAL_DENIED", "DENIED"}:
                denied_proc_count += 1
            avg_cpu = safe_div(agg.cpu_sum, agg.sample_count)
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
                    avg_cpu_pct=round(avg_cpu, 2),
                    peak_cpu_pct=round(agg.cpu_peak, 2),
                    cumulative_cpu_pct=round(agg.cpu_sum, 2),
                    equiv_cores_avg=round(avg_cpu / 100.0, 3),
                    whole_machine_pct_avg=round(avg_cpu / max(1, logical_cores), 2),
                    peak_rss_mb=round(agg.rss_peak / MIB, 1),
                    avg_rss_mb=round(safe_div(agg.rss_sum, agg.sample_count) / MIB, 1),
                    total_iops=agg.read_iops + agg.write_iops,
                    total_read_iops=agg.read_iops,
                    total_write_iops=agg.write_iops,
                    total_io_mb=round(agg.io_bytes / MIB, 2),
                    peak_gpu_pct=(
                        round(agg.gpu_peak, 2) if agg.gpu_peak is not None else None
                    ),
                    peak_gpu_shared_mb=(
                        round(agg.gpu_shared_peak_bytes / MIB, 1)
                        if agg.gpu_shared_peak_bytes is not None
                        else None
                    ),
                    parent_chain=_build_parent_chain(
                        agg.pid, agg.ppid, agg.name, pid_info
                    ),
                )
            )

        top_10_cpu = sorted(
            summaries, key=lambda x: x.cumulative_cpu_pct, reverse=True
        )[:10]
        top_10_iops = sorted(
            [s for s in summaries if s.total_iops > 0],
            key=lambda x: x.total_iops,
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
        max_cores_over_90 = 0
        hung_count = 0
        last_free_pct: float | None = None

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
                last_free_pct = float(r["sys_drive_free_pct"])

        p95_lat = percentile(disk_lat_vals, 95.0)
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
                round(last_free_pct, 2) if last_free_pct is not None else None
            ),
            max_timer_jitter_ms=max(jitter_vals) if jitter_vals else None,
            hung_window_count=hung_count,
            max_gpu_total_pct=round(max(gpu_vals), 2) if gpu_vals else None,
        )

        # Build Anomaly Incidents
        incidents: list[IncidentSummary] = []
        for row in anomaly_rows:
            affected = _parse_json_safe(row["affected_cores_json"], [])
            evidence = _parse_json_safe(row["evidence_json"], {})
            if not isinstance(affected, list):
                affected = []
            if not isinstance(evidence, dict):
                evidence = {}
            incidents.append(
                IncidentSummary(
                    event_id=int(row["event_id"]),
                    rule=str(row["rule_triggered"]),
                    severity=str(row["severity"]),
                    start_ts=int(row["start_time"]),
                    end_ts=int(row["end_time"]),
                    start_iso=format_iso(int(row["start_time"])),
                    end_iso=format_iso(int(row["end_time"])),
                    duration_sec=int(row["duration_sec"]),
                    affected_cores=[int(c) for c in affected],
                    evidence=evidence,
                    top_pid=int(row["top_pid"]) if row["top_pid"] is not None else None,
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
                    top_offenders_by_iops=list(
                        evidence.get("top_offenders_by_iops", [])
                    ),
                    top_offenders_by_cpu=list(evidence.get("top_offenders", [])),
                    offline_hint=str(row["root_cause_hint"] or ""),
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
            schema_version="1.2",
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
            ),
            executive_kpis=kpis,
            anomaly_incidents=incidents,
            top_10_by_cpu=top_10_cpu,
            top_10_by_iops=top_10_iops,
            top_10_by_memory=top_10_mem,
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
