"""Structured Markdown report exporter for WinPerfGuard v1.3."""

from __future__ import annotations

from pathlib import Path

from winperfguard.exporter.base import (
    RULE_LABELS,
    ReportPayload,
    truncate_text,
)


def _md_cell(value: object, max_len: int | None = None) -> str:
    text = "" if value is None else str(value)
    if max_len is not None:
        text = truncate_text(text, max_len)
    return text.replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _fmt_opt(val: float | int | None, suffix: str = "", digits: int = 1) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, int):
        return f"{val}{suffix}"
    return f"{val:.{digits}f}{suffix}"


def render_markdown(payload: ReportPayload) -> str:
    """Render ``ReportPayload`` into a Traditional Chinese Markdown document."""
    hp = payload.host_profile
    aw = payload.analysis_window
    kpi = payload.executive_kpis

    lines: list[str] = [
        "# WinPerfGuard v1.3 — Windows 11 效能與遲緩診斷報告",
        "",
        f"- **產出時間**：{payload.generated_at_iso}",
        f"- **分析區間**：`{aw.start_iso}` ～ `{aw.end_iso}`（共 {aw.total_samples} 筆採樣，斷層／休眠 {aw.wake_gaps} 次，偵測重開機 {aw.reboot_count} 次）",
        f"- **主機環境**：{hp.os}（{hp.logical_cores} 邏輯核心／{hp.privilege_mode}／供電：{hp.power_source}／GPU 選配：{'開啟' if hp.gpu_monitor_enabled else '關閉'}）",
        "",
        "## 一、核心 KPI 摘要",
        "",
        "| 指標項目 | 數值 | 說明 |",
        "| :--- | :--- | :--- |",
        f"| CPU 平均／峰值 | {kpi.avg_total_cpu_pct:.1f}% / {kpi.peak_total_cpu_pct:.1f}% | 整機總使用率 |",
        f"| 同時 ≥90% 最多核心數 | {kpi.max_simultaneous_cores_over_90} / {hp.logical_cores} | 對應規則 A 多核滿載 |",
        f"| 未歸因系統 CPU 平均／峰值 | {kpi.unattributed_system_cpu_avg_pct:.1f}% / {kpi.unattributed_system_cpu_peak_pct:.1f}% | 系統總 CPU 與可讀行程差額 |",
        f"| AC 最低 CPU 實際效能% | {_fmt_opt(kpi.min_cpu_perf_pct_on_ac, '%')} | 低於 50% 疑似過熱降頻／鎖頻 |",
        f"| 記憶體平均／峰值 | {kpi.avg_mem_pct:.1f}% / {kpi.peak_mem_pct:.1f}% | Swap 峰值 {kpi.peak_swap_pct:.1f}% |",
        f"| 硬碟延遲 P95 / 最高忙碌% | {_fmt_opt(kpi.p95_disk_latency_ms, ' ms')} / {_fmt_opt(kpi.max_disk_busy_pct, '%')} | 區間平均佇列上限 {_fmt_opt(kpi.max_avg_disk_queue_len, '', 2)} |",
        f"| 核心 DPC+ISR 最高／平均 | {_fmt_opt(kpi.max_dpc_isr_pct, '%')} / {_fmt_opt(kpi.avg_dpc_isr_pct, '%')} | 前景無回應 {kpi.hung_window_count} 次／最大抖動 {_fmt_opt(kpi.max_timer_jitter_ms, ' ms')} |",
        f"| 系統碟最低剩餘空間 | {_fmt_opt(kpi.min_sys_drive_free_pct if kpi.min_sys_drive_free_pct is not None else kpi.sys_drive_free_pct, '%')} | 低於 10% 觸發規則 E |",
    ]
    if kpi.max_gpu_total_pct is not None:
        lines.append(
            f"| GPU 最高總負載 | {kpi.max_gpu_total_pct:.1f}% | 選配兩段式 GPU 監控 |"
        )

    lines.extend(["", "## 二、異常事件明細（規則 A–G）", ""])
    if not payload.anomaly_incidents:
        lines.append("本區間未偵測到觸發門檻之異常事件。")
    else:
        lines.extend(
            [
                "| ID | 規則 | 等級 | 開始時間 | 持續 | 首要行程 | 診斷提示 |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for inc in payload.anomaly_incidents:
            label = RULE_LABELS.get(inc.rule, inc.rule)
            top = (
                f"{inc.top_process_name} (PID {inc.top_pid})"
                if inc.top_process_name
                else "系統層級"
            )
            lines.append(
                f"| #{inc.event_id} | {_md_cell(label)} | {inc.severity} | "
                f"{_md_cell(inc.start_iso)} | {inc.duration_sec}s | "
                f"{_md_cell(top)} | {_md_cell(inc.offline_hint, 180)} |"
            )

    lines.extend(["", "## 三、Top 10 CPU 行程（雙口徑）", ""])
    if not payload.top_10_by_cpu:
        lines.append("無可顯示之行程紀錄。")
    else:
        lines.extend(
            [
                "| PID | 程式名稱 | 等效核數(存活均) | 視窗整機%(均) | 峰值 CPU%(單核) | 權限 | 父行程鏈 | 啟動指令 |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for p in payload.top_10_by_cpu:
            chain = " → ".join(p.parent_chain)
            lines.append(
                f"| {p.pid} | {_md_cell(p.name)} | {p.active_equiv_cores_avg:.2f} | "
                f"{p.whole_machine_pct_avg:.2f}% | {p.peak_single_core_pct:.1f}% | "
                f"{p.access_status} | {_md_cell(chain, 120)} | {_md_cell(p.cmdline, 120)} |"
            )

    lines.extend(["", "## 四、Top 10 IOPS 行程", ""])
    if not payload.top_10_by_iops:
        lines.append("本區間無顯著 IOPS 紀錄。")
    else:
        lines.extend(
            [
                "| PID | 程式名稱 | 總 I/O 次數 | 平均 IOPS | 讀／寫次數 | 總流量 MB | 權限 |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for p in payload.top_10_by_iops:
            lines.append(
                f"| {p.pid} | {_md_cell(p.name)} | {p.total_io_ops} | {p.avg_iops:.1f} | "
                f"{p.total_read_ops} / {p.total_write_ops} | "
                f"{p.total_io_mb:.2f} | {p.access_status} |"
            )

    lines.extend(
        [
            "",
            "## 五、未歸因系統 CPU 分析",
            "",
            payload.unattributed_cpu_note,
            "",
            "## 六、排查建議",
            "",
        ]
    )
    for rec in payload.recommendations:
        lines.append(f"- {rec}")

    if payload.ai_enhanced_summary:
        lines.extend(
            [
                "",
                "## 七、外部 AI 增強分析摘要",
                "",
                payload.ai_enhanced_summary,
            ]
        )

    return "\n".join(lines) + "\n"


def export_markdown(payload: ReportPayload, output_path: Path | str) -> Path:
    """Write the Markdown report as UTF-8 and return the output path."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown(payload), encoding="utf-8")
    return out
