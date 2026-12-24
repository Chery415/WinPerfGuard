"""On-demand Tkinter export, settings, and live status UI (child process only).

This module MUST only be imported inside ``--export-ui``, ``--settings-ui``,
``--status-ui``, or ``--export-cli`` worker processes.
"""

from __future__ import annotations

from datetime import datetime
import json
import os
from pathlib import Path
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any

from winperfguard.analyzer import OptionalAiProvider, analyze_window
from winperfguard.config import AppConfig, AppPaths, load_config, save_config
from winperfguard.exporter.ai_bundle_exporter import (
    build_ai_context_summary,
    export_ai_bundle,
)
from winperfguard.exporter.docx_exporter import export_docx
from winperfguard.exporter.html_exporter import export_html
from winperfguard.exporter.md_exporter import export_markdown
from winperfguard.exporter.pdf_exporter import export_pdf
from winperfguard.os_integration import AutoStartManager
from winperfguard.storage import MetricsDatabase

_DT_FMT = "%Y-%m-%d %H:%M:%S"


def run_export_job(
    paths: AppPaths,
    start_ts: int,
    end_ts: int,
    output_dir: Path | str,
    formats: list[str],
    *,
    mask_sensitive: bool | None = None,
    config: AppConfig | None = None,
) -> dict[str, Any]:
    """Execute read-only WAL analysis and generate requested report artifacts."""
    cfg = config if config is not None else load_config(paths)
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    should_mask = (
        cfg.ai_mask_sensitive_info if mask_sensitive is None else mask_sensitive
    )

    normalized_formats = [f.strip().lower() for f in formats if f.strip()]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"WinPerfGuard_Report_{stamp}"

    generated: list[str] = []
    ai_used = False
    ai_error: str | None = None

    with MetricsDatabase(paths.db_path, read_only=True) as ro_db:
        payload = analyze_window(ro_db, int(start_ts), int(end_ts), config=cfg)

        if cfg.ai_api_enabled and cfg.ai_api_key.strip():
            summary_dict = build_ai_context_summary(
                payload, mask_sensitive=should_mask
            )
            ai_res = OptionalAiProvider().enhance(summary_dict, cfg)
            ai_used = ai_res.used_api
            ai_error = ai_res.error
            if ai_res.summary_text:
                payload.ai_enhanced_summary = ai_res.summary_text

        if "html" in normalized_formats:
            p = export_html(payload, out_dir / f"{base_name}.html")
            generated.append(str(p))
        if "docx" in normalized_formats:
            p = export_docx(payload, out_dir / f"{base_name}.docx")
            generated.append(str(p))
        if "pdf" in normalized_formats:
            p, _font = export_pdf(payload, out_dir / f"{base_name}.pdf")
            generated.append(str(p))
        if "md" in normalized_formats:
            p = export_markdown(payload, out_dir / f"{base_name}.md")
            generated.append(str(p))
        if "ai" in normalized_formats:
            bundle = export_ai_bundle(
                ro_db,
                payload,
                out_dir / f"AI_Bundle_{stamp}",
                mask_sensitive=should_mask,
            )
            generated.extend(
                [
                    str(bundle.summary_json_path),
                    str(bundle.system_csv_path),
                    str(bundle.process_csv_path),
                    str(bundle.anomaly_csv_path),
                ]
            )

    return {
        "output_dir": str(out_dir),
        "files": generated,
        "total_samples": payload.analysis_window.total_samples,
        "incident_count": len(payload.anomaly_incidents),
        "ai_used": ai_used,
        "ai_error": ai_error,
    }


def _parse_dt(text: str) -> int:
    dt = datetime.strptime(text.strip(), _DT_FMT)
    return int(dt.timestamp())


def _fmt_dt(ts: int | float) -> str:
    return datetime.fromtimestamp(float(ts)).strftime(_DT_FMT)


def run_export_dialog(paths: AppPaths, mode: str = "report") -> int:
    """Open the Tkinter report / AI bundle export dialog."""
    cfg = load_config(paths)
    default_out = (
        Path(cfg.last_export_dir)
        if cfg.last_export_dir
        else paths.default_export_dir
    )

    root = tk.Tk()
    root.title(
        "WinPerfGuard v1.2 — 匯出 AI 二次分析資料包"
        if mode == "ai"
        else "WinPerfGuard v1.2 — 匯出效能診斷報告"
    )
    root.geometry("560x420")
    root.resizable(False, False)

    frame = ttk.Frame(root, padding=16)
    frame.pack(fill="both", expand=True)

    now_ts = int(time.time())
    start_var = tk.StringVar(value=_fmt_dt(now_ts - 3600))
    end_var = tk.StringVar(value=_fmt_dt(now_ts))
    out_var = tk.StringVar(value=str(default_out))
    mask_var = tk.BooleanVar(value=cfg.ai_mask_sensitive_info)

    is_ai = mode == "ai"
    fmt_html = tk.BooleanVar(value=not is_ai)
    fmt_docx = tk.BooleanVar(value=not is_ai)
    fmt_pdf = tk.BooleanVar(value=not is_ai)
    fmt_md = tk.BooleanVar(value=not is_ai)
    fmt_ai = tk.BooleanVar(value=is_ai)

    def _set_preset(seconds: int | None) -> None:
        end_now = int(time.time())
        end_var.set(_fmt_dt(end_now))
        if seconds is None:
            start_var.set(_fmt_dt(end_now - 14 * 86400))
        else:
            start_var.set(_fmt_dt(end_now - seconds))

    ttk.Label(frame, text="快速時間區間：", font=("Microsoft JhengHei", 10, "bold")).grid(
        row=0, column=0, columnspan=3, sticky="w", pady=(0, 6)
    )
    preset_row = ttk.Frame(frame)
    preset_row.grid(row=1, column=0, columnspan=3, sticky="w", pady=(0, 10))
    for label, sec in (
        ("最近 1 小時", 3600),
        ("最近 4 小時", 14400),
        ("最近 24 小時", 86400),
        ("最近 7 天", 7 * 86400),
        ("全部 14 天", None),
    ):
        ttk.Button(
            preset_row, text=label, command=lambda s=sec: _set_preset(s)
        ).pack(side="left", padx=(0, 6))

    ttk.Label(frame, text="開始時間：").grid(row=2, column=0, sticky="w", pady=4)
    ttk.Entry(frame, textvariable=start_var, width=26).grid(
        row=2, column=1, columnspan=2, sticky="w", pady=4
    )
    ttk.Label(frame, text="結束時間：").grid(row=3, column=0, sticky="w", pady=4)
    ttk.Entry(frame, textvariable=end_var, width=26).grid(
        row=3, column=1, columnspan=2, sticky="w", pady=4
    )

    ttk.Label(frame, text="輸出格式：", font=("Microsoft JhengHei", 10, "bold")).grid(
        row=4, column=0, columnspan=3, sticky="w", pady=(10, 4)
    )
    fmt_box = ttk.Frame(frame)
    fmt_box.grid(row=5, column=0, columnspan=3, sticky="w", pady=(0, 8))
    ttk.Checkbutton(fmt_box, text="HTML 互動報告", variable=fmt_html).grid(row=0, column=0, sticky="w", padx=(0, 14))
    ttk.Checkbutton(fmt_box, text="Word (.docx)", variable=fmt_docx).grid(row=0, column=1, sticky="w", padx=(0, 14))
    ttk.Checkbutton(fmt_box, text="PDF (.pdf)", variable=fmt_pdf).grid(row=0, column=2, sticky="w")
    ttk.Checkbutton(fmt_box, text="Markdown (.md)", variable=fmt_md).grid(row=1, column=0, sticky="w", padx=(0, 14), pady=(4, 0))
    ttk.Checkbutton(fmt_box, text="AI 二次分析資料包 (JSON+CSV)", variable=fmt_ai).grid(row=1, column=1, columnspan=2, sticky="w", pady=(4, 0))

    ttk.Label(frame, text="輸出資料夾：").grid(row=6, column=0, sticky="w", pady=(8, 4))
    ttk.Entry(frame, textvariable=out_var, width=42).grid(row=6, column=1, sticky="ew", pady=(8, 4))

    def _browse() -> None:
        chosen = filedialog.askdirectory(initialdir=out_var.get() or str(Path.home()))
        if chosen:
            out_var.set(chosen)

    ttk.Button(frame, text="瀏覽...", command=_browse).grid(row=6, column=2, padx=(6, 0), pady=(8, 4))

    ttk.Checkbutton(
        frame, text="去識別化遮罩使用者路徑與帳號名稱", variable=mask_var
    ).grid(row=7, column=0, columnspan=3, sticky="w", pady=(8, 8))

    progress = ttk.Progressbar(frame, mode="indeterminate")
    progress.grid(row=8, column=0, columnspan=3, sticky="ew", pady=(4, 6))
    status_var = tk.StringVar(value="就緒")
    ttk.Label(frame, textvariable=status_var).grid(row=9, column=0, columnspan=3, sticky="w")

    btn_row = ttk.Frame(frame)
    btn_row.grid(row=10, column=0, columnspan=3, sticky="e", pady=(14, 0))

    export_btn = ttk.Button(btn_row, text="開始匯出")
    export_btn.pack(side="left", padx=(0, 8))
    ttk.Button(btn_row, text="關閉", command=root.destroy).pack(side="left")

    def _do_export() -> None:
        selected: list[str] = []
        if fmt_html.get():
            selected.append("html")
        if fmt_docx.get():
            selected.append("docx")
        if fmt_pdf.get():
            selected.append("pdf")
        if fmt_md.get():
            selected.append("md")
        if fmt_ai.get():
            selected.append("ai")
        if not selected:
            messagebox.showwarning("未選擇格式", "請至少勾選一種輸出格式。")
            return
        if not paths.db_path.exists():
            messagebox.showerror("找不到資料庫", f"尚未建立監控資料庫：\n{paths.db_path}")
            return
        try:
            s_ts = _parse_dt(start_var.get())
            e_ts = _parse_dt(end_var.get())
            if e_ts <= s_ts:
                raise ValueError("結束時間必須晚於開始時間。")
        except ValueError as exc:
            messagebox.showerror("時間格式錯誤", f"請使用 YYYY-MM-DD HH:MM:SS 格式。\n{exc}")
            return

        out_dir = Path(out_var.get().strip() or str(paths.default_export_dir))
        cfg.last_export_dir = str(out_dir)
        cfg.ai_mask_sensitive_info = mask_var.get()
        save_config(cfg, paths)

        export_btn.config(state="disabled")
        status_var.set("正在產生報告，請稍候...")
        progress.start(12)

        def _worker() -> None:
            try:
                manifest = run_export_job(
                    paths,
                    s_ts,
                    e_ts,
                    out_dir,
                    selected,
                    mask_sensitive=mask_var.get(),
                    config=cfg,
                )

                def _done_ok() -> None:
                    progress.stop()
                    export_btn.config(state="normal")
                    status_var.set(f"完成，共產出 {len(manifest['files'])} 個檔案。")
                    open_it = messagebox.askyesno(
                        "匯出完成",
                        f"已成功產出 {len(manifest['files'])} 個檔案（分析 {manifest['total_samples']} 筆採樣）。\n\n是否開啟輸出資料夾？",
                    )
                    if open_it:
                        try:
                            os.startfile(str(out_dir))
                        except OSError:
                            pass

                root.after(0, _done_ok)
            except Exception as exc:

                def _done_err(err: Exception = exc) -> None:
                    progress.stop()
                    export_btn.config(state="normal")
                    status_var.set("匯出失敗")
                    messagebox.showerror("匯出失敗", str(err))

                root.after(0, _done_err)

        threading.Thread(target=_worker, daemon=True).start()

    export_btn.config(command=_do_export)
    frame.columnconfigure(1, weight=1)
    root.mainloop()
    return 0


def run_settings_dialog(paths: AppPaths) -> int:
    """Open the Tkinter settings dialog."""
    cfg = load_config(paths)
    mgr = AutoStartManager()
    auto_status = mgr.get_status()

    root = tk.Tk()
    root.title("WinPerfGuard v1.2 — 系統設定")
    root.geometry("540x430")
    root.resizable(False, False)

    frame = ttk.Frame(root, padding=16)
    frame.pack(fill="both", expand=True)

    interval_var = tk.StringVar(value=str(cfg.sampling_interval_sec))
    retention_var = tk.StringVar(value=str(cfg.retention_days))
    gpu_var = tk.BooleanVar(value=cfg.gpu_monitor_enabled)
    autostart_var = tk.BooleanVar(value=auto_status.enabled)
    ai_enabled_var = tk.BooleanVar(value=cfg.ai_api_enabled)
    ai_provider_var = tk.StringVar(value=cfg.ai_provider)
    ai_url_var = tk.StringVar(value=cfg.ai_api_base_url)
    ai_model_var = tk.StringVar(value=cfg.ai_model)
    ai_key_var = tk.StringVar(value=cfg.ai_api_key)
    ai_mask_var = tk.BooleanVar(value=cfg.ai_mask_sensitive_info)

    ttk.Label(frame, text="基本採集設定", font=("Microsoft JhengHei", 10, "bold")).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 6))
    ttk.Label(frame, text="採樣間隔（秒，5–300）：").grid(row=1, column=0, sticky="w", pady=3)
    ttk.Entry(frame, textvariable=interval_var, width=12).grid(row=1, column=1, sticky="w", pady=3)
    ttk.Label(frame, text="資料保留天數（1–90）：").grid(row=2, column=0, sticky="w", pady=3)
    ttk.Entry(frame, textvariable=retention_var, width=12).grid(row=2, column=1, sticky="w", pady=3)
    ttk.Checkbutton(frame, text="啟用選配兩段式 GPU 監控（預設關閉）", variable=gpu_var).grid(row=3, column=0, columnspan=2, sticky="w", pady=3)
    ttk.Checkbutton(
        frame,
        text=f"開機登入自動啟動（目前：{auto_status.method if auto_status.enabled else '未啟用'}）",
        variable=autostart_var,
    ).grid(row=4, column=0, columnspan=2, sticky="w", pady=3)

    ttk.Separator(frame, orient="horizontal").grid(row=5, column=0, columnspan=2, sticky="ew", pady=12)
    ttk.Label(frame, text="外部 AI API（預設關閉，純本機離線）", font=("Microsoft JhengHei", 10, "bold")).grid(row=6, column=0, columnspan=2, sticky="w", pady=(0, 6))
    ttk.Checkbutton(frame, text="啟用外部 AI API 增強分析", variable=ai_enabled_var).grid(row=7, column=0, columnspan=2, sticky="w", pady=3)
    ttk.Label(frame, text="供應商：").grid(row=8, column=0, sticky="w", pady=3)
    ttk.Combobox(frame, textvariable=ai_provider_var, values=("none", "openai", "anthropic", "gemini", "custom"), state="readonly", width=18).grid(row=8, column=1, sticky="w", pady=3)
    ttk.Label(frame, text="API Base URL（可空）：").grid(row=9, column=0, sticky="w", pady=3)
    ttk.Entry(frame, textvariable=ai_url_var, width=38).grid(row=9, column=1, sticky="ew", pady=3)
    ttk.Label(frame, text="模型名稱（可空）：").grid(row=10, column=0, sticky="w", pady=3)
    ttk.Entry(frame, textvariable=ai_model_var, width=28).grid(row=10, column=1, sticky="w", pady=3)
    ttk.Label(frame, text="API Key：").grid(row=11, column=0, sticky="w", pady=3)
    ttk.Entry(frame, textvariable=ai_key_var, width=38, show="*").grid(row=11, column=1, sticky="ew", pady=3)
    ttk.Checkbutton(frame, text="送出前遮罩使用者路徑與帳號", variable=ai_mask_var).grid(row=12, column=0, columnspan=2, sticky="w", pady=3)

    def _save() -> None:
        updated = AppConfig(
            sampling_interval_sec=interval_var.get(),  # type: ignore[arg-type]
            retention_days=retention_var.get(),  # type: ignore[arg-type]
            gpu_monitor_enabled=gpu_var.get(),
            auto_start_enabled=autostart_var.get(),
            auto_start_method=cfg.auto_start_method,
            process_filter_cpu_pct=cfg.process_filter_cpu_pct,
            process_filter_rss_mb=cfg.process_filter_rss_mb,
            process_filter_iops=cfg.process_filter_iops,
            record_all_processes_during_anomaly=cfg.record_all_processes_during_anomaly,
            ai_api_enabled=ai_enabled_var.get(),
            ai_provider=ai_provider_var.get(),
            ai_api_base_url=ai_url_var.get(),
            ai_api_key=ai_key_var.get(),
            ai_model=ai_model_var.get(),
            ai_mask_sensitive_info=ai_mask_var.get(),
            last_export_dir=cfg.last_export_dir,
        )
        if autostart_var.get() != auto_status.enabled:
            if autostart_var.get():
                args = (
                    "--daemon"
                    if getattr(sys, "frozen", False)
                    else "-m winperfguard --daemon"
                )
                res = mgr.enable(Path(sys.executable), args=args)
                updated.auto_start_enabled = res.enabled
                updated.auto_start_method = res.method
            else:
                mgr.disable()
                updated.auto_start_enabled = False
                updated.auto_start_method = "NONE"

        save_config(updated, paths)
        messagebox.showinfo("已儲存", "設定已儲存並將自動套用至背景常駐程式。")
        root.destroy()

    btns = ttk.Frame(frame)
    btns.grid(row=13, column=0, columnspan=2, sticky="e", pady=(14, 0))
    ttk.Button(btns, text="儲存設定", command=_save).pack(side="left", padx=(0, 8))
    ttk.Button(btns, text="取消", command=root.destroy).pack(side="left")

    frame.columnconfigure(1, weight=1)
    root.mainloop()
    return 0


def run_status_dialog(paths: AppPaths) -> int:
    """Open the read-only live status viewer dialog."""
    root = tk.Tk()
    root.title("WinPerfGuard v1.2 — 即時狀態檢視")
    root.geometry("540x400")

    frame = ttk.Frame(root, padding=14)
    frame.pack(fill="both", expand=True)

    text = tk.Text(frame, wrap="word", font=("Microsoft JhengHei", 9), state="disabled")
    text.pack(fill="both", expand=True)

    def _refresh() -> None:
        lines: list[str] = []
        if not paths.db_path.exists():
            lines.append(f"尚未建立資料庫：{paths.db_path}")
        else:
            try:
                with MetricsDatabase(paths.db_path, read_only=True) as ro_db:
                    row = ro_db.get_latest_system_metric()
                    if row is None:
                        lines.append("尚無採樣紀錄，請稍候 15 秒。")
                    else:
                        ts = int(row["timestamp"])
                        cores = json.loads(row["cpu_per_core_json"] or "[]")
                        lines.append(f"最新採樣時間：{_fmt_dt(ts)}")
                        lines.append(
                            f"CPU 總計：{row['cpu_total_pct']:.1f}% ｜ 單核最高：{row['core_max_pct']:.1f}% ｜ ≥90% 核心數：{row['cores_over_90_count']}"
                        )
                        lines.append(
                            f"各核心：{[round(float(c), 1) for c in cores]}"
                        )
                        lines.append(
                            f"CPU 實際效能%：{row['cpu_perf_pct']} ｜ 供電：{'AC/桌機' if row['power_plugged'] == 1 else '電池'}"
                        )
                        lines.append(
                            f"記憶體：{row['mem_pct']:.1f}% ｜ Swap：{row['swap_pct']:.1f}% ｜ C: 剩餘：{row['sys_drive_free_pct']}%"
                        )
                        lines.append(
                            f"硬碟忙碌：{row['disk_busy_pct']}% ｜ 讀延遲：{row['disk_avg_read_ms']} ms ｜ 寫延遲：{row['disk_avg_write_ms']} ms ｜ 平均佇列：{row['disk_avg_queue_len']}"
                        )
                        lines.append(
                            f"核心 ISR：{row['cpu_interrupt_pct']}% ｜ DPC：{row['cpu_dpc_pct']}% ｜ 喚醒抖動：{row['timer_jitter_ms']} ms ｜ GPU：{row['gpu_total_pct']}"
                        )
                    lines.append("")
                    lines.append("=== 最近 5 筆異常事件 ===")
                    events = ro_db.query_anomaly_events(0, int(time.time()) + 60)
                    for ev in reversed(events[-5:]):
                        lines.append(
                            f"#{ev['event_id']} [{ev['severity']}] {ev['rule_triggered']} "
                            f"{_fmt_dt(ev['start_time'])} ({ev['duration_sec']}s) — {ev['top_process_name'] or '系統層級'}"
                        )
                    if not events:
                        lines.append("目前無異常事件紀錄。")
            except Exception as exc:
                lines.append(f"讀取狀態失敗：{exc}")

        text.config(state="normal")
        text.delete("1.0", "end")
        text.insert("1.0", "\n".join(lines))
        text.config(state="disabled")

    btns = ttk.Frame(frame)
    btns.pack(fill="x", pady=(10, 0))
    ttk.Button(btns, text="重新整理", command=_refresh).pack(side="left")
    ttk.Button(btns, text="關閉", command=root.destroy).pack(side="right")

    _refresh()
    root.mainloop()
    return 0
