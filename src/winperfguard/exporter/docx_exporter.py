"""Word (``.docx``) formal diagnostic report exporter using ``python-docx``."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

from winperfguard.exporter.base import (
    RULE_LABELS,
    ReportPayload,
    truncate_text,
)

CJK_FONT_NAME = "微軟正黑體"


def _fmt_opt(val: float | int | None, suffix: str = "", digits: int = 1) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, int):
        return f"{val}{suffix}"
    return f"{val:.{digits}f}{suffix}"


def _set_run_font(run: object, font_name: str = CJK_FONT_NAME, size_pt: float = 9.5) -> None:
    run.font.name = font_name  # type: ignore[attr-defined]
    run.font.size = Pt(size_pt)  # type: ignore[attr-defined]
    run.font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)  # type: ignore[attr-defined]
    rpr = run._element.get_or_add_rPr()  # type: ignore[attr-defined]
    rfonts = rpr.get_or_add_rFonts()
    rfonts.set(qn("w:eastAsia"), font_name)


def _apply_doc_fonts(doc: Document) -> None:
    normal = doc.styles["Normal"]
    normal.font.name = CJK_FONT_NAME
    normal.font.size = Pt(9.5)
    normal.font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)
    rpr = normal.element.get_or_add_rPr()
    rfonts = rpr.get_or_add_rFonts()
    rfonts.set(qn("w:eastAsia"), CJK_FONT_NAME)


def _add_styled_table(
    doc: Document, headers: list[str], rows: list[list[str]]
) -> None:
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    hdr_cells = table.rows[0].cells
    for idx, text in enumerate(headers):
        hdr_cells[idx].text = ""
        run = hdr_cells[idx].paragraphs[0].add_run(text)
        run.bold = True
        _set_run_font(run, size_pt=9.0)

    for rdata in rows:
        row_cells = table.add_row().cells
        for idx, text in enumerate(rdata):
            row_cells[idx].text = ""
            run = row_cells[idx].paragraphs[0].add_run(text)
            _set_run_font(run, size_pt=8.5)


def export_docx(payload: ReportPayload, output_path: Path | str) -> Path:
    """Create a white-background formal Word (``.docx``) report."""
    doc = Document()
    _apply_doc_fonts(doc)

    title_p = doc.add_paragraph()
    title_run = title_p.add_run("WinPerfGuard v1.3 — Windows 11 效能與遲緩診斷報告")
    title_run.bold = True
    _set_run_font(title_run, size_pt=16.0)

    hp = payload.host_profile
    aw = payload.analysis_window
    kpi = payload.executive_kpis

    meta_p = doc.add_paragraph()
    meta_run = meta_p.add_run(
        f"分析區間：{aw.start_iso} ～ {aw.end_iso}（共 {aw.total_samples} 筆採樣，斷層／休眠 {aw.wake_gaps} 次，偵測重開機 {aw.reboot_count} 次）\n"
        f"主機環境：{hp.os} ｜ {hp.logical_cores} 邏輯核心 ｜ {hp.privilege_mode} ｜ 供電：{hp.power_source} ｜ "
        f"GPU 選配：{'開啟' if hp.gpu_monitor_enabled else '關閉'}\n"
        f"產出時間：{payload.generated_at_iso}"
    )
    _set_run_font(meta_run, size_pt=9.0)

    h1 = doc.add_paragraph()
    h1_r = h1.add_run("一、核心 KPI 摘要")
    h1_r.bold = True
    _set_run_font(h1_r, size_pt=12.0)

    kpi_rows = [
        ["CPU 平均 / 峰值", f"{kpi.avg_total_cpu_pct:.1f}% / {kpi.peak_total_cpu_pct:.1f}%", f"同時 ≥90% 最多 {kpi.max_simultaneous_cores_over_90} 核"],
        ["未歸因系統 CPU 平均 / 峰值", f"{kpi.unattributed_system_cpu_avg_pct:.1f}% / {kpi.unattributed_system_cpu_peak_pct:.1f}%", "系統總 CPU 與可讀行程總和差額"],
        ["AC 最低 CPU 實際效能%", _fmt_opt(kpi.min_cpu_perf_pct_on_ac, "%"), "低於 50% 疑似過熱降頻／電源鎖頻"],
        ["記憶體平均 / 峰值", f"{kpi.avg_mem_pct:.1f}% / {kpi.peak_mem_pct:.1f}%", f"Swap 峰值 {kpi.peak_swap_pct:.1f}%"],
        ["硬碟延遲 P95 / 最高忙碌%", f"{_fmt_opt(kpi.p95_disk_latency_ms, ' ms')} / {_fmt_opt(kpi.max_disk_busy_pct, '%')}", f"平均佇列上限 {_fmt_opt(kpi.max_avg_disk_queue_len, '', 2)}"],
        ["核心 DPC+ISR 最高 / 平均", f"{_fmt_opt(kpi.max_dpc_isr_pct, '%')} / {_fmt_opt(kpi.avg_dpc_isr_pct, '%')}", f"前景無回應 {kpi.hung_window_count} 次"],
        ["系統碟最低剩餘空間", _fmt_opt(kpi.min_sys_drive_free_pct if kpi.min_sys_drive_free_pct is not None else kpi.sys_drive_free_pct, "%"), "低於 10% 觸發規則 E"],
    ]
    _add_styled_table(doc, ["指標項目", "數值", "說明"], kpi_rows)

    h2 = doc.add_paragraph()
    h2_r = h2.add_run("二、異常事件明細（規則 A–G）")
    h2_r.bold = True
    _set_run_font(h2_r, size_pt=12.0)

    if payload.anomaly_incidents:
        inc_rows = [
            [
                f"#{inc.event_id}",
                RULE_LABELS.get(inc.rule, inc.rule),
                inc.severity,
                f"{inc.start_iso}\n({inc.duration_sec}s)",
                f"{inc.top_process_name} (PID {inc.top_pid})" if inc.top_process_name else "系統層級",
                truncate_text(inc.offline_hint, 160),
            ]
            for inc in payload.anomaly_incidents
        ]
        _add_styled_table(
            doc, ["ID", "規則", "等級", "時間／持續", "首要行程", "診斷提示"], inc_rows
        )
    else:
        p = doc.add_paragraph()
        _set_run_font(p.add_run("本分析區間未偵測到觸發門檻之異常事件。"))

    h3 = doc.add_paragraph()
    h3_r = h3.add_run("三、Top 10 CPU 行程（雙口徑與父行程鏈）")
    h3_r.bold = True
    _set_run_font(h3_r, size_pt=12.0)

    if payload.top_10_by_cpu:
        cpu_rows = [
            [
                str(p.pid),
                p.name,
                f"{p.active_equiv_cores_avg:.2f}",
                f"{p.whole_machine_pct_avg:.2f}%",
                f"{p.peak_single_core_pct:.1f}%",
                p.access_status,
                truncate_text(" → ".join(p.parent_chain), 110),
            ]
            for p in payload.top_10_by_cpu
        ]
        _add_styled_table(
            doc,
            ["PID", "程式名稱", "等效核數(存活)", "視窗整機%", "峰值CPU%(單核)", "權限", "父行程鏈"],
            cpu_rows,
        )
    else:
        p = doc.add_paragraph()
        _set_run_font(p.add_run("無可顯示之行程紀錄。"))

    h4 = doc.add_paragraph()
    h4_r = h4.add_run("四、Top 10 IOPS 行程")
    h4_r.bold = True
    _set_run_font(h4_r, size_pt=12.0)

    if payload.top_10_by_iops:
        iops_rows = [
            [
                str(p.pid),
                p.name,
                f"{p.total_io_ops:,}",
                f"{p.avg_iops:.1f}",
                f"{p.total_read_ops:,} / {p.total_write_ops:,}",
                f"{p.total_io_mb:.2f}",
                p.access_status,
            ]
            for p in payload.top_10_by_iops
        ]
        _add_styled_table(
            doc,
            ["PID", "程式名稱", "總 I/O 次數", "平均 IOPS", "讀 / 寫次數", "流量 MB", "權限"],
            iops_rows,
        )
    else:
        p = doc.add_paragraph()
        _set_run_font(p.add_run("本區間無顯著 IOPS 紀錄。"))

    h5 = doc.add_paragraph()
    h5_r = h5.add_run("五、未歸因系統 CPU 分析與排查建議")
    h5_r.bold = True
    _set_run_font(h5_r, size_pt=12.0)

    note_p = doc.add_paragraph()
    _set_run_font(note_p.add_run(payload.unattributed_cpu_note), size_pt=9.5)
    for rec in payload.recommendations:
        rp = doc.add_paragraph()
        _set_run_font(rp.add_run(f"• {rec}"), size_pt=9.5)

    if payload.ai_enhanced_summary:
        h6 = doc.add_paragraph()
        h6_r = h6.add_run("六、外部 AI 增強分析摘要")
        h6_r.bold = True
        _set_run_font(h6_r, size_pt=12.0)
        ap = doc.add_paragraph()
        _set_run_font(ap.add_run(payload.ai_enhanced_summary), size_pt=9.0)

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out))
    return out
