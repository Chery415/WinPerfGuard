"""Self-contained offline HTML report exporter with inline SVG charts."""

from __future__ import annotations

import html
from pathlib import Path

from winperfguard.exporter.base import (
    RULE_LABELS,
    ReportPayload,
    TimelinePoint,
    downsample_timeline,
    truncate_text,
)


def _esc(val: object, max_len: int | None = None) -> str:
    text = "" if val is None else str(val)
    if max_len is not None:
        text = truncate_text(text, max_len)
    return html.escape(text, quote=True)


def _fmt_opt(val: float | int | None, suffix: str = "", digits: int = 1) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, int):
        return f"{val}{suffix}"
    return f"{val:.{digits}f}{suffix}"


def _heat_color(pct: float) -> str:
    p = max(0.0, min(100.0, pct))
    if p < 25.0:
        return "#e2f4ea"
    if p < 50.0:
        return "#8ad6a7"
    if p < 75.0:
        return "#f5cf58"
    if p < 90.0:
        return "#f28c38"
    return "#d93838"


def _build_heatmap_svg(points: list[TimelinePoint], logical_cores: int) -> str:
    sampled = downsample_timeline(points, max_points=80)
    if not sampled:
        return '<p class="muted">無足夠採樣資料繪製核心熱力圖。</p>'

    num_cores = max(
        logical_cores,
        max((len(pt.per_core) for pt in sampled), default=1),
    )
    left_pad = 58
    top_pad = 16
    bottom_pad = 24
    chart_w = 880
    cell_h = 18
    height = top_pad + num_cores * cell_h + bottom_pad
    col_w = chart_w / max(1, len(sampled))
    total_w = left_pad + chart_w + 16

    rects: list[str] = []
    labels: list[str] = []

    for c in range(num_cores):
        y = top_pad + c * cell_h
        labels.append(
            f'<text x="{left_pad - 6}" y="{y + 13}" text-anchor="end" '
            f'font-size="11" fill="#334155">Core {c}</text>'
        )
        for i, pt in enumerate(sampled):
            val = pt.per_core[c] if c < len(pt.per_core) else 0.0
            x = left_pad + i * col_w
            color = _heat_color(val)
            tip = f"{pt.iso} | Core {c}: {val:.1f}%"
            rects.append(
                f'<rect class="hm-cell" x="{x:.1f}" y="{y}" '
                f'width="{max(1.0, col_w - 0.5):.1f}" height="{cell_h - 2}" '
                f'fill="{color}" data-tip="{_esc(tip)}">'
                f"<title>{_esc(tip)}</title></rect>"
            )

    # First & last timestamp labels
    labels.append(
        f'<text x="{left_pad}" y="{height - 6}" font-size="10" fill="#64748b">'
        f"{_esc(sampled[0].iso[11:19])}</text>"
    )
    labels.append(
        f'<text x="{left_pad + chart_w}" y="{height - 6}" text-anchor="end" '
        f'font-size="10" fill="#64748b">{_esc(sampled[-1].iso[11:19])}</text>'
    )

    return (
        f'<svg viewBox="0 0 {total_w} {height}" width="100%" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="CPU per-core heatmap">'
        + "".join(labels)
        + "".join(rects)
        + "</svg>"
    )


def _polyline(
    values: list[float | None],
    *,
    left_pad: float,
    top_pad: float,
    chart_w: float,
    chart_h: float,
    y_max: float,
    color: str,
    width: float = 2.0,
    dash: str = "",
) -> str:
    n = len(values)
    if n == 0:
        return ""
    segments: list[list[str]] = []
    curr: list[str] = []
    for i, val in enumerate(values):
        if val is None:
            if len(curr) >= 2:
                segments.append(curr)
            curr = []
            continue
        x = left_pad + (i / max(1, n - 1)) * chart_w if n > 1 else left_pad + chart_w / 2
        y = top_pad + chart_h - (max(0.0, min(y_max, val)) / y_max) * chart_h
        curr.append(f"{x:.1f},{y:.1f}")
    if len(curr) >= 2:
        segments.append(curr)
    dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
    return "".join(
        f'<polyline fill="none" stroke="{color}" stroke-width="{width}"{dash_attr} '
        f'points="{" ".join(seg)}" />'
        for seg in segments
    )


def _build_blindspot_svg(points: list[TimelinePoint]) -> str:
    sampled = downsample_timeline(points, max_points=180)
    if len(sampled) < 2:
        return '<p class="muted">需至少 2 筆採樣資料才能繪製趨勢圖。</p>'

    left_pad = 48.0
    right_pad = 16.0
    top_pad = 18.0
    bottom_pad = 28.0
    chart_w = 880.0
    chart_h = 200.0
    total_w = int(left_pad + chart_w + right_pad)
    total_h = int(top_pad + chart_h + bottom_pad)

    cpu_vals: list[float | None] = [pt.cpu_total_pct for pt in sampled]
    perf_vals: list[float | None] = [pt.cpu_perf_pct for pt in sampled]
    lat_vals: list[float | None] = [pt.disk_latency_ms for pt in sampled]
    dpc_vals: list[float | None] = [pt.dpc_isr_pct for pt in sampled]

    grid: list[str] = []
    for tick in (0, 25, 50, 75, 100, 125, 150):
        y = top_pad + chart_h - (tick / 150.0) * chart_h
        stroke = "#cbd5e1" if tick != 50 else "#ef4444"
        dash = ' stroke-dasharray="4 4"' if tick == 50 else ""
        grid.append(
            f'<line x1="{left_pad}" y1="{y:.1f}" x2="{left_pad + chart_w}" y2="{y:.1f}" '
            f'stroke="{stroke}" stroke-width="1"{dash} />'
        )
        grid.append(
            f'<text x="{left_pad - 6}" y="{y + 4:.1f}" text-anchor="end" '
            f'font-size="10" fill="#64748b">{tick}</text>'
        )

    wake_lines: list[str] = []
    for i, pt in enumerate(sampled):
        if pt.marker_flag == "SYSTEM_WAKE":
            x = left_pad + (i / max(1, len(sampled) - 1)) * chart_w
            wake_lines.append(
                f'<line x1="{x:.1f}" y1="{top_pad}" x2="{x:.1f}" y2="{top_pad + chart_h}" '
                f'stroke="#94a3b8" stroke-dasharray="2 3" stroke-width="1.5" />'
                f'<text x="{x + 3:.1f}" y="{top_pad + 10}" font-size="9" fill="#64748b">WAKE</text>'
            )

    lines_svg = (
        _polyline(cpu_vals, left_pad=left_pad, top_pad=top_pad, chart_w=chart_w, chart_h=chart_h, y_max=150.0, color="#2563eb", width=2.0)
        + _polyline(perf_vals, left_pad=left_pad, top_pad=top_pad, chart_w=chart_w, chart_h=chart_h, y_max=150.0, color="#16a34a", width=1.8, dash="6 3")
        + _polyline(lat_vals, left_pad=left_pad, top_pad=top_pad, chart_w=chart_w, chart_h=chart_h, y_max=150.0, color="#ea580c", width=1.8)
        + _polyline(dpc_vals, left_pad=left_pad, top_pad=top_pad, chart_w=chart_w, chart_h=chart_h, y_max=150.0, color="#9333ea", width=1.6)
    )

    time_labels = (
        f'<text x="{left_pad}" y="{total_h - 6}" font-size="10" fill="#64748b">{_esc(sampled[0].iso)}</text>'
        f'<text x="{left_pad + chart_w}" y="{total_h - 6}" text-anchor="end" font-size="10" fill="#64748b">{_esc(sampled[-1].iso)}</text>'
    )

    return (
        f'<svg viewBox="0 0 {total_w} {total_h}" width="100%" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="System blind-spot trend chart">'
        + "".join(grid)
        + "".join(wake_lines)
        + lines_svg
        + time_labels
        + "</svg>"
    )


def _severity_badge(severity: str) -> str:
    cls = {
        "CRITICAL": "badge-crit",
        "WARNING": "badge-warn",
        "INFO": "badge-info",
    }.get(severity.upper(), "badge-info")
    return f'<span class="badge {cls}">{_esc(severity)}</span>'


def render_html(payload: ReportPayload) -> str:
    """Render a 100% offline self-contained HTML diagnostic report."""
    hp = payload.host_profile
    aw = payload.analysis_window
    kpi = payload.executive_kpis

    heatmap_svg = _build_heatmap_svg(payload.timeline, hp.logical_cores)
    trend_svg = _build_blindspot_svg(payload.timeline)

    incident_rows = ""
    if payload.anomaly_incidents:
        parts: list[str] = []
        for inc in payload.anomaly_incidents:
            label = RULE_LABELS.get(inc.rule, inc.rule)
            top = (
                f"{inc.top_process_name} (PID {inc.top_pid})"
                if inc.top_process_name
                else "系統層級"
            )
            parts.append(
                "<tr>"
                f"<td>#{inc.event_id}</td>"
                f"<td>{_esc(label)}</td>"
                f"<td>{_severity_badge(inc.severity)}</td>"
                f"<td>{_esc(inc.start_iso)}</td>"
                f"<td>{inc.duration_sec}s</td>"
                f"<td>{_esc(top)}</td>"
                f"<td>{_esc(inc.offline_hint)}</td>"
                "</tr>"
            )
        incident_rows = "".join(parts)
    else:
        incident_rows = '<tr><td colspan="7" class="muted">本分析區間未觸發任何異常規則。</td></tr>'

    cpu_rows = ""
    for p in payload.top_10_by_cpu:
        access_cls = "badge-warn" if p.access_status != "OK" else "badge-ok"
        chain = " → ".join(p.parent_chain)
        cpu_rows += (
            "<tr>"
            f"<td>{p.pid}</td>"
            f"<td><strong>{_esc(p.name)}</strong></td>"
            f"<td>{p.active_equiv_cores_avg:.2f}</td>"
            f"<td>{p.whole_machine_pct_avg:.2f}%</td>"
            f"<td>{p.peak_single_core_pct:.1f}%</td>"
            f"<td>{p.peak_rss_mb:.1f} MB</td>"
            f'<td><span class="badge {access_cls}">{_esc(p.access_status)}</span></td>'
            f"<td class='mono small'>{_esc(chain, 140)}<br>{_esc(p.cmdline, 180)}</td>"
            "</tr>"
        )

    iops_rows = ""
    if payload.top_10_by_iops:
        for p in payload.top_10_by_iops:
            iops_rows += (
                "<tr>"
                f"<td>{p.pid}</td>"
                f"<td><strong>{_esc(p.name)}</strong></td>"
                f"<td>{p.total_io_ops:,}</td>"
                f"<td>{p.avg_iops:.1f}</td>"
                f"<td>{p.total_read_ops:,} / {p.total_write_ops:,}</td>"
                f"<td>{p.total_io_mb:.2f} MB</td>"
                f"<td>{_esc(p.access_status)}</td>"
                "</tr>"
            )
    else:
        iops_rows = '<tr><td colspan="7" class="muted">本區間無顯著 IOPS 紀錄。</td></tr>'

    rec_items = "".join(f"<li>{_esc(r)}</li>" for r in payload.recommendations)
    ai_section = ""
    if payload.ai_enhanced_summary:
        ai_section = (
            '<section class="card"><h2>七、外部 AI 增強分析摘要</h2>'
            f'<pre class="ai-box">{_esc(payload.ai_enhanced_summary)}</pre></section>'
        )

    return f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>WinPerfGuard v1.3 — 效能與遲緩診斷報告</title>
<style>
  body {{ font-family: "Microsoft JhengHei", "Segoe UI", system-ui, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  header {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 20px 24px; margin-bottom: 18px; }}
  header h1 {{ margin: 0 0 8px 0; font-size: 22px; color: #0f172a; }}
  .meta {{ color: #475569; font-size: 13px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .kpi {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }}
  .kpi .label {{ font-size: 12px; color: #64748b; margin-bottom: 4px; }}
  .kpi .val {{ font-size: 20px; font-weight: 700; color: #0f172a; }}
  .kpi .sub {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; overflow-x: auto; }}
  h2 {{ margin: 0 0 12px 0; font-size: 16px; color: #1e293b; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f1f5f9; color: #334155; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge-crit {{ background: #fee2e2; color: #991b1b; }}
  .badge-warn {{ background: #fef3c7; color: #92400e; }}
  .badge-info {{ background: #dbeafe; color: #1e40af; }}
  .badge-ok {{ background: #dcfce7; color: #166534; }}
  .legend {{ display: flex; flex-wrap: wrap; gap: 14px; font-size: 12px; color: #475569; margin-bottom: 8px; }}
  .sw {{ display: inline-block; width: 12px; height: 12px; border-radius: 2px; vertical-align: middle; margin-right: 4px; }}
  .muted {{ color: #64748b; font-size: 13px; }}
  .mono {{ font-family: Consolas, "Courier New", monospace; }}
  .small {{ font-size: 11px; color: #334155; word-break: break-all; }}
  .hover-bar {{ min-height: 20px; font-size: 12px; color: #334155; margin-top: 6px; }}
  details summary {{ cursor: pointer; font-weight: 600; color: #1e293b; padding: 4px 0; }}
  .ai-box {{ white-space: pre-wrap; background: #f8fafc; border: 1px solid #e2e8f0; padding: 12px; border-radius: 6px; font-size: 13px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>WinPerfGuard v1.3 — Windows 11 效能與遲緩診斷報告</h1>
    <div class="meta">
      分析區間：{_esc(aw.start_iso)} ～ {_esc(aw.end_iso)}（共 {aw.total_samples} 筆採樣，斷層／休眠 {aw.wake_gaps} 次，偵測重開機 {aw.reboot_count} 次）<br />
      主機設定：{_esc(hp.os)} ｜ {hp.logical_cores} 邏輯核心 ｜ {_esc(hp.privilege_mode)} ｜ 供電：{_esc(hp.power_source)} ｜ GPU 選配：{'開啟' if hp.gpu_monitor_enabled else '關閉'} ｜ 產出：{_esc(payload.generated_at_iso)}
    </div>
  </header>

  <div class="kpi-grid">
    <div class="kpi"><div class="label">CPU 平均 / 峰值</div><div class="val">{kpi.avg_total_cpu_pct:.1f}% / {kpi.peak_total_cpu_pct:.1f}%</div><div class="sub">同時 ≥90% 最多 {kpi.max_simultaneous_cores_over_90} 核</div></div>
    <div class="kpi"><div class="label">AC 最低 CPU 效能%</div><div class="val">{_fmt_opt(kpi.min_cpu_perf_pct_on_ac, '%')}</div><div class="sub">低於 50% 疑似過熱降頻</div></div>
    <div class="kpi"><div class="label">硬碟 P95 延遲</div><div class="val">{_fmt_opt(kpi.p95_disk_latency_ms, ' ms')}</div><div class="sub">平均佇列上限 {_fmt_opt(kpi.max_avg_disk_queue_len, '', 2)}</div></div>
    <div class="kpi"><div class="label">DPC+ISR 最高 / 平均</div><div class="val">{_fmt_opt(kpi.max_dpc_isr_pct, '%')}</div><div class="sub">平均 {_fmt_opt(kpi.avg_dpc_isr_pct, '%')} ｜ 無回應 {kpi.hung_window_count} 次</div></div>
    <div class="kpi"><div class="label">未歸因系統 CPU</div><div class="val">{kpi.unattributed_system_cpu_avg_pct:.1f}%</div><div class="sub">峰值 {kpi.unattributed_system_cpu_peak_pct:.1f}%</div></div>
    <div class="kpi"><div class="label">記憶體峰值 / 系統碟最低空間</div><div class="val">{kpi.peak_mem_pct:.1f}%</div><div class="sub">C: 最低 {_fmt_opt(kpi.min_sys_drive_free_pct if kpi.min_sys_drive_free_pct is not None else kpi.sys_drive_free_pct, '%')}</div></div>
  </div>

  <section class="card">
    <h2>一、各邏輯核心 CPU 使用率熱力圖</h2>
    <div class="legend">
      <span><span class="sw" style="background:#e2f4ea"></span>&lt;25%</span>
      <span><span class="sw" style="background:#8ad6a7"></span>25–50%</span>
      <span><span class="sw" style="background:#f5cf58"></span>50–75%</span>
      <span><span class="sw" style="background:#f28c38"></span>75–90%</span>
      <span><span class="sw" style="background:#d93838"></span>≥90%</span>
    </div>
    {heatmap_svg}
    <div id="hm-hover" class="hover-bar muted">將滑鼠移至色塊上可查看核心負載時間點。</div>
  </section>

  <section class="card">
    <h2>二、盲區趨勢圖（CPU% / 實際效能% / 磁碟延遲 ms / DPC+ISR%）</h2>
    <div class="legend">
      <span><span class="sw" style="background:#2563eb"></span>CPU 總計%</span>
      <span><span class="sw" style="background:#16a34a"></span>CPU 實際效能% (NOCAP100)</span>
      <span><span class="sw" style="background:#ef4444"></span>50% 降頻參考線</span>
      <span><span class="sw" style="background:#ea580c"></span>硬碟延遲 (ms)</span>
      <span><span class="sw" style="background:#9333ea"></span>DPC+ISR%</span>
    </div>
    {trend_svg}
  </section>

  <section class="card">
    <h2>三、異常事件明細（規則 A–G）</h2>
    <table>
      <thead><tr><th>ID</th><th>規則</th><th>等級</th><th>開始時間</th><th>持續</th><th>首要行程</th><th>診斷提示</th></tr></thead>
      <tbody>{incident_rows}</tbody>
    </table>
  </section>

  <section class="card">
    <details open>
      <summary>四、Top 10 CPU 行程（含存活等效核數、視窗整機% 與父行程鏈）</summary>
      <table>
        <thead><tr><th>PID</th><th>程式名稱</th><th>等效核數(存活均)</th><th>視窗整機%(均)</th><th>峰值 CPU%(單核)</th><th>峰值 RSS</th><th>權限</th><th>父行程鏈與啟動指令</th></tr></thead>
        <tbody>{cpu_rows}</tbody>
      </table>
    </details>
  </section>

  <section class="card">
    <details open>
      <summary>五、Top 10 IOPS 行程（4K 小檔隨機讀寫排查）</summary>
      <table>
        <thead><tr><th>PID</th><th>程式名稱</th><th>總 I/O 次數</th><th>平均 IOPS</th><th>讀 / 寫次數</th><th>總流量</th><th>權限</th></tr></thead>
        <tbody>{iops_rows}</tbody>
      </table>
    </details>
  </section>

  <section class="card">
    <h2>六、未歸因系統 CPU 分析與排查建議</h2>
    <p>{_esc(payload.unattributed_cpu_note)}</p>
    <ul>{rec_items}</ul>
  </section>

  {ai_section}
</div>
<script>
(function() {{
  var bar = document.getElementById("hm-hover");
  if (!bar) return;
  document.addEventListener("mouseover", function(e) {{
    if (e.target && e.target.getAttribute) {{
      var tip = e.target.getAttribute("data-tip");
      if (tip) bar.textContent = tip;
    }}
  }});
}})();
</script>
</body>
</html>
"""


def export_html(payload: ReportPayload, output_path: Path | str) -> Path:
    """Write the offline single-file HTML report as UTF-8."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(payload), encoding="utf-8")
    return out
