"""Traditional Chinese PDF report exporter powered by ``fpdf2`` + ``msjh.ttc``."""

from __future__ import annotations

import logging
from pathlib import Path
import sys

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from winperfguard.exporter.base import (
    RULE_LABELS,
    ReportPayload,
    truncate_text,
)

# Suppress benign fontTools "MERG NOT subset" messages when subsetting msjh.ttc.
logging.getLogger("fontTools.subset").setLevel(logging.ERROR)

_FONT_CANDIDATES: tuple[tuple[str, str, str | None], ...] = (
    ("MSJH", r"C:\Windows\Fonts\msjh.ttc", r"C:\Windows\Fonts\msjhbd.ttc"),
    ("KAIU", r"C:\Windows\Fonts\kaiu.ttf", None),
)


def _break_long_tokens(text: str, max_chunk: int = 44) -> str:
    """Insert spaces inside unbroken long tokens so ``multi_cell`` never overflows."""
    if not text:
        return ""
    out_lines: list[str] = []
    for line in str(text).splitlines():
        words: list[str] = []
        for word in line.split(" "):
            if len(word) <= max_chunk:
                words.append(word)
            else:
                chunks = [
                    word[i : i + max_chunk]
                    for i in range(0, len(word), max_chunk)
                ]
                words.append(" ".join(chunks))
        out_lines.append(" ".join(words))
    return "\n".join(out_lines)


def _fmt_opt(val: float | int | None, suffix: str = "", digits: int = 1) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, int):
        return f"{val}{suffix}"
    return f"{val:.{digits}f}{suffix}"


def _register_cjk_font(pdf: FPDF) -> tuple[str, bool]:
    """Register best available Traditional Chinese font; returns ``(family, has_bold)``."""
    project_font = (
        Path(__file__).resolve().parents[3] / "fonts" / "NotoSansTC-Regular.ttf"
    )
    candidates: list[tuple[str, str, str | None]] = list(_FONT_CANDIDATES)
    if project_font.exists():
        candidates.append(("NotoSansTC", str(project_font), None))

    for family, regular_path, bold_path in candidates:
        if not Path(regular_path).exists():
            continue
        try:
            pdf.add_font(family, "", regular_path)
            has_bold = False
            if bold_path and Path(bold_path).exists():
                try:
                    pdf.add_font(family, "B", bold_path)
                    has_bold = True
                except Exception:
                    has_bold = False
            return family, has_bold
        except Exception:
            continue

    # Non-Windows fallback (ASCII only)
    return "Helvetica", True


class _DiagnosticPdf(FPDF):
    def __init__(self) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.font_family_name = "Helvetica"
        self.has_bold_font = True

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font(self.font_family_name, "", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            8,
            f"WinPerfGuard v1.3 — Page {self.page_no()} / {{nb}}",
            align="C",
        )


def _set_style(pdf: _DiagnosticPdf, size: float, bold: bool = False) -> None:
    style = "B" if (bold and pdf.has_bold_font) else ""
    pdf.set_font(pdf.font_family_name, style, size)


def _section_title(pdf: _DiagnosticPdf, text: str) -> None:
    pdf.ln(3)
    _set_style(pdf, 12, bold=True)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0,
        8,
        text,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_draw_color(203, 213, 225)
    y = pdf.get_y()
    pdf.line(pdf.l_margin, y, pdf.w - pdf.r_margin, y)
    pdf.ln(2)


def export_pdf(
    payload: ReportPayload, output_path: Path | str
) -> tuple[Path, str]:
    """Generate a Traditional Chinese PDF report.

    Returns ``(output_path, font_family_used)``.
    """
    pdf = _DiagnosticPdf()
    pdf.alias_nb_pages()
    pdf.set_margins(14, 14, 14)
    pdf.set_auto_page_break(auto=True, margin=16)

    family, has_bold = _register_cjk_font(pdf)
    pdf.font_family_name = family
    pdf.has_bold_font = has_bold

    # On non-CJK fallback, keep text safe to avoid Latin-1 encoding crashes.
    def _safe(text: str) -> str:
        if family == "Helvetica" and sys.platform != "win32":
            return text.encode("latin-1", "replace").decode("latin-1")
        return _break_long_tokens(text)

    pdf.add_page()
    pdf.set_text_color(15, 23, 42)
    _set_style(pdf, 16, bold=True)
    pdf.cell(
        0,
        10,
        _safe("WinPerfGuard v1.3 — Windows 11 效能與遲緩診斷報告"),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    hp = payload.host_profile
    aw = payload.analysis_window
    kpi = payload.executive_kpis

    _set_style(pdf, 9)
    pdf.set_text_color(71, 85, 105)
    pdf.multi_cell(
        0,
        5,
        _safe(
            f"分析區間：{aw.start_iso} ～ {aw.end_iso}（共 {aw.total_samples} 筆採樣，斷層／休眠 {aw.wake_gaps} 次，偵測重開機 {aw.reboot_count} 次）\n"
            f"主機環境：{hp.os} ｜ {hp.logical_cores} 邏輯核心 ｜ {hp.privilege_mode} ｜ 供電：{hp.power_source} ｜ "
            f"GPU 選配：{'開啟' if hp.gpu_monitor_enabled else '關閉'}\n"
            f"產出時間：{payload.generated_at_iso}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    _section_title(pdf, _safe("一、核心 KPI 摘要"))
    _set_style(pdf, 9)
    pdf.set_text_color(30, 41, 59)
    kpi_lines = [
        f"• CPU 平均 / 峰值：{kpi.avg_total_cpu_pct:.1f}% / {kpi.peak_total_cpu_pct:.1f}%（同時 ≥90% 最多 {kpi.max_simultaneous_cores_over_90} 核）",
        f"• 未歸因系統 CPU：{kpi.unattributed_system_cpu_avg_pct:.1f}%（峰值 {kpi.unattributed_system_cpu_peak_pct:.1f}%）",
        f"• AC 最低 CPU 實際效能%：{_fmt_opt(kpi.min_cpu_perf_pct_on_ac, '%')}（低於 50% 疑似過熱降頻／鎖頻）",
        f"• 記憶體平均 / 峰值：{kpi.avg_mem_pct:.1f}% / {kpi.peak_mem_pct:.1f}%（Swap 峰值 {kpi.peak_swap_pct:.1f}%）",
        f"• 硬碟延遲 P95 / 最高忙碌%：{_fmt_opt(kpi.p95_disk_latency_ms, ' ms')} / {_fmt_opt(kpi.max_disk_busy_pct, '%')}（佇列上限 {_fmt_opt(kpi.max_avg_disk_queue_len, '', 2)}）",
        f"• 核心 DPC+ISR 最高 / 平均：{_fmt_opt(kpi.max_dpc_isr_pct, '%')} / {_fmt_opt(kpi.avg_dpc_isr_pct, '%')}（前景無回應 {kpi.hung_window_count} 次）",
        f"• 系統碟最低剩餘空間：{_fmt_opt(kpi.min_sys_drive_free_pct if kpi.min_sys_drive_free_pct is not None else kpi.sys_drive_free_pct, '%')}",
    ]
    for line in kpi_lines:
        pdf.multi_cell(0, 5.2, _safe(line), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    _section_title(pdf, _safe("二、異常事件明細（規則 A–G）"))
    _set_style(pdf, 8.5)
    if not payload.anomaly_incidents:
        pdf.multi_cell(
            0,
            5,
            _safe("本分析區間未偵測到觸發門檻之異常事件。"),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
    else:
        for inc in payload.anomaly_incidents:
            label = RULE_LABELS.get(inc.rule, inc.rule)
            top = (
                f"{inc.top_process_name} (PID {inc.top_pid})"
                if inc.top_process_name
                else "系統層級"
            )
            block = (
                f"#{inc.event_id} [{inc.severity}] {label}\n"
                f"時間：{inc.start_iso} ～ {inc.end_iso}（持續 {inc.duration_sec}s）｜ 首要：{top}\n"
                f"提示：{truncate_text(inc.offline_hint, 200)}"
            )
            pdf.multi_cell(0, 4.8, _safe(block), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(1.5)

    _section_title(pdf, _safe("三、Top 10 CPU 行程（雙口徑）"))
    _set_style(pdf, 8)
    for p in payload.top_10_by_cpu:
        line = (
            f"PID {p.pid} {p.name} ｜ 等效 {p.active_equiv_cores_avg:.2f} 核(存活) ｜ "
            f"視窗整機 {p.whole_machine_pct_avg:.2f}% ｜ 峰值(單核) {p.peak_single_core_pct:.1f}% ｜ "
            f"RSS {p.peak_rss_mb:.1f} MB ｜ {p.access_status}\n"
            f"   指令：{truncate_text(p.cmdline, 180)}"
        )
        pdf.multi_cell(0, 4.5, _safe(line), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)

    _section_title(pdf, _safe("四、Top 10 IOPS 行程"))
    _set_style(pdf, 8)
    if not payload.top_10_by_iops:
        pdf.multi_cell(
            0,
            4.8,
            _safe("本區間無顯著 IOPS 紀錄。"),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
    else:
        for p in payload.top_10_by_iops:
            line = (
                f"PID {p.pid} {p.name} ｜ 總 I/O {p.total_io_ops:,} 次 (均 {p.avg_iops:.1f}/s) "
                f"（讀 {p.total_read_ops:,} / 寫 {p.total_write_ops:,}）｜ "
                f"流量 {p.total_io_mb:.2f} MB ｜ {p.access_status}"
            )
            pdf.multi_cell(0, 4.6, _safe(line), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    _section_title(pdf, _safe("五、未歸因系統 CPU 分析與排查建議"))
    _set_style(pdf, 8.8)
    pdf.multi_cell(
        0,
        5,
        _safe(payload.unattributed_cpu_note),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(1.5)
    for rec in payload.recommendations:
        pdf.multi_cell(
            0, 5, _safe(f"• {rec}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )

    if payload.ai_enhanced_summary:
        _section_title(pdf, _safe("六、外部 AI 增強分析摘要"))
        _set_style(pdf, 8.5)
        pdf.multi_cell(
            0,
            4.8,
            _safe(payload.ai_enhanced_summary),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    pdf.output(str(out))
    return out, family
