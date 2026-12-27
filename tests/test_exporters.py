"""Phase 3 tests: OfflineAnalyzer, OptionalAiProvider, and all 5 exporters."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import re
import sys

from docx import Document
import pytest

from winperfguard.analyzer import (
    OfflineAnalyzer,
    OptionalAiProvider,
    analyze_window,
    mask_payload_for_ai,
)
from winperfguard.config import AppConfig
from winperfguard.exporter.ai_bundle_exporter import (
    ATTACHED_CSV_NAMES,
    MAX_SUMMARY_CHARS,
    export_ai_bundle,
)
from winperfguard.exporter.docx_exporter import export_docx
from winperfguard.exporter.html_exporter import export_html
from winperfguard.exporter.md_exporter import export_markdown
from winperfguard.exporter.pdf_exporter import export_pdf
from winperfguard.storage import (
    ACCESS_DENIED_SENTINEL,
    AnomalyEventRecord,
    MetricsDatabase,
    ProcessCatalogRecord,
    ProcessMetricRecord,
    ProcessSampleRecord,
    SystemMetricRecord,
)


def _seed_realistic_db(db_path: Path) -> tuple[int, int]:
    """Populate a realistic 20-tick SQLite WAL database with blind-spot events."""
    start_ts = 1_766_538_000  # 2025-12-24 approx
    long_cmdline = (
        r"C:\Users\Alice\Projects\build\python.exe --pipe|test "
        + "very_long_argument_without_spaces_" * 10
    )
    with MetricsDatabase(db_path) as db:
        db.initialize()
        for i in range(20):
            ts = start_ts + i * 15
            is_wake = i == 10
            cores = (
                [95.0, 94.0, 92.0, 91.0] + [12.0] * 8
                if 3 <= i <= 6
                else [12.0] * 12
            )
            cpu_tot = 0.0 if is_wake else round(sum(cores) / 12.0, 2)
            sys_rec = SystemMetricRecord(
                timestamp=ts,
                cpu_total_pct=cpu_tot,
                cpu_per_core_json=json.dumps([0.0] * 12 if is_wake else cores),
                cpu_perf_pct=None if is_wake else (42.0 if i in (12, 13, 14) else 118.0),
                power_plugged=1,
                cpu_interrupt_pct=None if is_wake else (6.0 if i in (15, 16) else 0.5),
                cpu_dpc_pct=None if is_wake else (6.2 if i in (15, 16) else 0.4),
                mem_total_bytes=32 * 1024**3,
                mem_used_bytes=16 * 1024**3,
                mem_pct=50.0,
                swap_pct=2.0,
                disk_read_bytes=0 if is_wake else 1024 * 512,
                disk_write_bytes=0 if is_wake else 1024 * 256,
                disk_busy_pct=None if is_wake else (94.5 if i in (7, 8, 9) else 12.0),
                disk_avg_read_ms=None if is_wake else (82.1 if i in (7, 8, 9) else 2.2),
                disk_avg_write_ms=None if is_wake else (15.0 if i in (7, 8, 9) else 1.8),
                disk_avg_queue_len=None if is_wake else (4.6 if i in (7, 8, 9) else 0.3),
                sys_drive_free_pct=18.5,
                net_sent_bytes=4096,
                net_recv_bytes=8192,
                gpu_total_pct=None,
                core_max_pct=0.0 if is_wake else max(cores),
                cores_over_90_count=0 if is_wake else sum(1 for c in cores if c >= 90.0),
                timer_jitter_ms=15,
                hung_window_detected=0,
                marker_flag="SYSTEM_WAKE" if is_wake else ("APP_START" if i == 0 else None),
            )
            samples = (
                []
                if is_wake
                else [
                    ProcessSampleRecord(
                        catalog=ProcessCatalogRecord(
                            pid=100, create_time=1.0, ppid=4, parent_name="System",
                            name="explorer.exe", exe_path=r"C:\Windows\explorer.exe",
                            cmdline="explorer.exe", username=r"CORP\Alice", access_status="OK",
                        ),
                        metrics=ProcessMetricRecord(
                            timestamp=ts, status="running", cpu_pct=2.0,
                            rss_bytes=120 * 1024**2, io_read_count=5, io_write_count=2,
                        ),
                    ),
                    ProcessSampleRecord(
                        catalog=ProcessCatalogRecord(
                            pid=200, create_time=2.0, ppid=100, parent_name="explorer.exe",
                            name="cmd.exe", exe_path=r"C:\Windows\System32\cmd.exe",
                            cmdline="cmd.exe /c build", username=r"CORP\Alice", access_status="OK",
                        ),
                        metrics=ProcessMetricRecord(
                            timestamp=ts, status="running", cpu_pct=1.0,
                            rss_bytes=20 * 1024**2, io_read_count=1, io_write_count=1,
                        ),
                    ),
                    ProcessSampleRecord(
                        catalog=ProcessCatalogRecord(
                            pid=300, create_time=3.0, ppid=200, parent_name="cmd.exe",
                            name="python.exe", exe_path=r"C:\Users\Alice\Projects\build\python.exe",
                            cmdline=long_cmdline, username=r"CORP\Alice", access_status="OK",
                        ),
                        metrics=ProcessMetricRecord(
                            timestamp=ts, status="running",
                            cpu_pct=340.0 if 3 <= i <= 6 else 18.0,
                            rss_bytes=420 * 1024**2,
                            io_read_bytes=1024 * 64, io_write_bytes=1024 * 32,
                            io_read_count=40, io_write_count=20,
                        ),
                    ),
                    ProcessSampleRecord(
                        catalog=ProcessCatalogRecord(
                            pid=9412, create_time=4.0, ppid=4, parent_name="services.exe",
                            name="SearchIndexer.exe",
                            exe_path=ACCESS_DENIED_SENTINEL,
                            cmdline=ACCESS_DENIED_SENTINEL,
                            username=ACCESS_DENIED_SENTINEL,
                            access_status="PARTIAL_DENIED",
                        ),
                        metrics=ProcessMetricRecord(
                            timestamp=ts, status="running", cpu_pct=12.0,
                            rss_bytes=180 * 1024**2,
                            io_read_bytes=1024 * 512, io_write_bytes=1024 * 128,
                            io_read_count=2000 if i in (7, 8, 9) else 20,
                            io_write_count=500 if i in (7, 8, 9) else 5,
                        ),
                    ),
                ]
            )
            db.write_tick_batch(sys_rec, samples)

        db.insert_anomaly_event(
            AnomalyEventRecord(
                start_time=start_ts + 45,
                end_time=start_ts + 90,
                duration_sec=45,
                severity="CRITICAL",
                rule_triggered="RULE_A_MULTI_CORE",
                affected_cores_json="[0,1,2,3]",
                evidence_json=json.dumps(
                    {
                        "cores_over_90_count": 4,
                        "top_offenders": [{"pid": 300, "name": "python.exe", "cpu_pct": 340.0}],
                    }
                ),
                top_pid=300,
                top_process_name="python.exe",
                top_cmdline=long_cmdline,
                peak_cpu_pct=340.0,
                avg_cpu_pct=320.0,
                root_cause_hint="4 個核心持續 >= 90%，首要高佔用行程為 python.exe (PID 300)。",
            )
        )
        db.insert_anomaly_event(
            AnomalyEventRecord(
                start_time=start_ts + 105,
                end_time=start_ts + 135,
                duration_sec=30,
                severity="WARNING",
                rule_triggered="RULE_E_DISK_LATENCY",
                evidence_json=json.dumps(
                    {
                        "disk_busy_pct": 94.5,
                        "avg_read_ms": 82.1,
                        "avg_queue_len": 4.6,
                        "throughput_mb_s": 14.2,
                        "top_offenders_by_iops": [
                            {"pid": 9412, "name": "SearchIndexer.exe", "iops_delta": 7500, "access_status": "PARTIAL_DENIED"}
                        ],
                    }
                ),
                top_pid=9412,
                top_process_name="SearchIndexer.exe",
                root_cause_hint="吞吐量僅 14.2 MB/s 但平均讀取延遲達 82.1 ms、平均佇列 4.6。",
            )
        )
    return start_ts, start_ts + 19 * 15


def test_offline_analyzer_kpis_chains_and_empty_window(tmp_path: Path) -> None:
    db_path = tmp_path / "analysis.db"
    start_ts, end_ts = _seed_realistic_db(db_path)

    with MetricsDatabase(db_path, read_only=True) as ro_db:
        payload = analyze_window(ro_db, start_ts, end_ts, config=AppConfig())
        assert payload.schema_version == "1.3"
        assert payload.analysis_window.total_samples == 20
        assert payload.analysis_window.wake_gaps == 1
        assert payload.host_profile.logical_cores == 12
        assert payload.host_profile.power_source == "AC_OR_DESKTOP"

        kpi = payload.executive_kpis
        assert kpi.max_simultaneous_cores_over_90 == 4
        assert kpi.min_cpu_perf_pct_on_ac == 42.0
        assert kpi.p95_disk_latency_ms is not None and kpi.p95_disk_latency_ms > 50.0
        assert kpi.max_avg_disk_queue_len == 4.6
        assert kpi.max_dpc_isr_pct == 12.2
        assert kpi.sys_drive_free_pct == 18.5
        assert kpi.min_sys_drive_free_pct == 18.5
        assert kpi.unattributed_system_cpu_avg_pct >= 0.0

        assert payload.top_10_by_cpu[0].name == "python.exe"
        assert payload.top_10_by_cpu[0].parent_chain == [
            "EXITED_PARENT(4)",
            "explorer.exe(100)",
            "cmd.exe(200)",
            "python.exe(300)",
        ]
        assert payload.top_10_by_iops[0].name == "SearchIndexer.exe"
        assert payload.top_10_by_iops[0].access_status == "PARTIAL_DENIED"
        assert len(payload.anomaly_incidents) == 2
        assert len(payload.recommendations) >= 2

        # Empty window must not crash
        empty = OfflineAnalyzer().analyze(ro_db, start_ts - 9999, start_ts - 5000)
        assert empty.analysis_window.total_samples == 0
        assert empty.top_10_by_cpu == []
        assert empty.executive_kpis.avg_total_cpu_pct == 0.0


def test_optional_ai_provider_disabled_masking_and_error_handling() -> None:
    called = []

    def fake_post(url: str, headers: dict, body: dict) -> dict:
        called.append((url, headers, body))
        return {"choices": [{"message": {"content": "AI 增強診斷摘要"}}]}

    provider = OptionalAiProvider(http_post_fn=fake_post)
    sample_summary = {
        "username": r"CORP\Alice",
        "exe_path": r"C:\Users\Alice\work\secret.py",
    }

    # Disabled -> ZERO network calls
    res_off = provider.enhance(sample_summary, AppConfig(ai_api_enabled=False))
    assert res_off.used_api is False
    assert called == []

    # Masking helper
    masked = mask_payload_for_ai(sample_summary)
    assert masked["username"] == "[MASKED_USER]"
    assert r"\Users\[USER]\work\secret.py" in masked["exe_path"]

    # Enabled with mock -> returns summary and sends masked content
    cfg_on = AppConfig(
        ai_api_enabled=True,
        ai_provider="openai",
        ai_api_key="sk-test-key",
        ai_mask_sensitive_info=True,
    )
    res_on = provider.enhance(sample_summary, cfg_on)
    assert res_on.used_api is True
    assert res_on.summary_text == "AI 增強診斷摘要"
    assert res_on.error is None
    sent_prompt = called[0][2]["messages"][0]["content"]
    assert "Alice" not in sent_prompt
    assert "[MASKED_USER]" in sent_prompt

    # Network failure degrades gracefully without raising
    def boom(*_args: object) -> dict:
        raise OSError("network unreachable")

    res_err = OptionalAiProvider(http_post_fn=boom).enhance(sample_summary, cfg_on)
    assert res_err.used_api is True
    assert res_err.summary_text is None
    assert "network unreachable" in (res_err.error or "")


def test_all_five_exporters_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "export_test.db"
    start_ts, end_ts = _seed_realistic_db(db_path)

    with MetricsDatabase(db_path, read_only=True) as ro_db:
        payload = analyze_window(ro_db, start_ts, end_ts, config=AppConfig())
        payload.ai_enhanced_summary = "測試可選 AI 摘要區段。"

        # 1. Markdown
        md_path = export_markdown(payload, tmp_path / "report.md")
        md_text = md_path.read_text(encoding="utf-8")
        assert "WinPerfGuard v1.3" in md_text
        assert "SearchIndexer.exe" in md_text
        assert "\\|" in md_text  # escaped pipe in cmdline

        # 2. Offline self-contained HTML
        html_path = export_html(payload, tmp_path / "report.html")
        html_text = html_path.read_text(encoding="utf-8")
        assert "<svg" in html_text
        assert "效能與遲緩診斷報告" in html_text
        assert not re.search(r"<script[^>]+src=['\"]https?://", html_text, re.I)
        assert not re.search(r"<link[^>]+href=['\"]https?://", html_text, re.I)

        # 3. Word (.docx)
        docx_path = export_docx(payload, tmp_path / "report.docx")
        assert docx_path.exists() and docx_path.stat().st_size > 10_000
        doc = Document(str(docx_path))
        full_doc_text = "\n".join(p.text for p in doc.paragraphs)
        assert "WinPerfGuard v1.3" in full_doc_text
        assert "核心 KPI 摘要" in full_doc_text

        # 4. PDF (.pdf) with msjh.ttc Traditional Chinese & long unspaced token safety
        pdf_path, font_used = export_pdf(payload, tmp_path / "report.pdf")
        assert pdf_path.exists()
        raw_pdf = pdf_path.read_bytes()
        assert raw_pdf.startswith(b"%PDF")
        assert len(raw_pdf) > 5_000
        if sys.platform == "win32":
            assert font_used == "MSJH"

        # 5. AI Bundle (Schema v1.3 JSON + 3 raw CSVs, all redacted)
        bundle = export_ai_bundle(
            ro_db, payload, tmp_path / "ai_bundle", mask_sensitive=True
        )
        assert bundle.summary_json_path.exists()
        assert bundle.summary_char_count <= MAX_SUMMARY_CHARS
        summary_obj = json.loads(
            bundle.summary_json_path.read_text(encoding="utf-8")
        )
        assert summary_obj["schema_version"] == "1.3"
        for key in (
            "schema_notes",
            "host_profile",
            "analysis_window",
            "executive_kpis",
            "session_summaries",
            "anomaly_summary",
            "anomaly_incidents",
            "top_10_by_cpu",
            "top_10_by_iops",
            "top_10_by_io_bytes",
            "attached_raw_csv_files",
        ):
            assert key in summary_obj
        assert summary_obj["attached_raw_csv_files"] == ATTACHED_CSV_NAMES
        # Masked user path check across JSON AND raw CSVs (BUG-07)
        assert "Alice" not in json.dumps(summary_obj, ensure_ascii=False)
        assert "Alice" not in bundle.process_csv_path.read_text(encoding="utf-8-sig")
        assert "Alice" not in bundle.anomaly_csv_path.read_text(encoding="utf-8-sig")

        with bundle.system_csv_path.open(encoding="utf-8-sig") as f:
            sys_csv_rows = list(csv.DictReader(f))
        assert len(sys_csv_rows) == 20

        with bundle.process_csv_path.open(encoding="utf-8-sig") as f:
            proc_csv_rows = list(csv.DictReader(f))
        assert len(proc_csv_rows) == 19 * 4

        with bundle.anomaly_csv_path.open(encoding="utf-8-sig") as f:
            ev_csv_rows = list(csv.DictReader(f))
        assert len(ev_csv_rows) == 2
