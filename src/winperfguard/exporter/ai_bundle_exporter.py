"""AI secondary-analysis bundle exporter (Schema v1.2 JSON + 3 raw CSVs)."""

from __future__ import annotations

import csv
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any

from winperfguard.analyzer.ai_provider import mask_payload_for_ai
from winperfguard.exporter.base import ReportPayload, truncate_text
from winperfguard.storage.db import MetricsDatabase

MAX_SUMMARY_CHARS = 30_000
ATTACHED_CSV_NAMES = [
    "raw_system_metrics.csv",
    "raw_process_metrics.csv",
    "raw_anomaly_events.csv",
]


@dataclass(frozen=True)
class AiBundleResult:
    """Paths and size metadata for an exported AI analysis bundle."""

    output_dir: Path
    summary_json_path: Path
    system_csv_path: Path
    process_csv_path: Path
    anomaly_csv_path: Path
    summary_char_count: int


def build_ai_context_summary(
    payload: ReportPayload,
    *,
    mask_sensitive: bool = False,
    max_chars: int = MAX_SUMMARY_CHARS,
) -> dict[str, Any]:
    """Construct compact Schema v1.2 JSON dictionary capped under ``max_chars``."""
    kpi = payload.executive_kpis
    summary: dict[str, Any] = {
        "schema_version": "1.2",
        "host_profile": payload.host_profile.to_dict(),
        "analysis_window": {
            "start_iso": payload.analysis_window.start_iso,
            "end_iso": payload.analysis_window.end_iso,
            "total_samples": payload.analysis_window.total_samples,
            "wake_gaps": payload.analysis_window.wake_gaps,
        },
        "executive_kpis": {
            "avg_total_cpu_pct": kpi.avg_total_cpu_pct,
            "peak_total_cpu_pct": kpi.peak_total_cpu_pct,
            "max_simultaneous_cores_over_90": kpi.max_simultaneous_cores_over_90,
            "unattributed_system_cpu_avg_pct": kpi.unattributed_system_cpu_avg_pct,
            "min_cpu_perf_pct_on_ac": kpi.min_cpu_perf_pct_on_ac,
            "p95_disk_latency_ms": kpi.p95_disk_latency_ms,
            "max_avg_disk_queue_len": kpi.max_avg_disk_queue_len,
            "max_dpc_isr_pct": kpi.max_dpc_isr_pct,
            "sys_drive_free_pct": kpi.sys_drive_free_pct,
        },
        "anomaly_incidents": [
            {
                "event_id": inc.event_id,
                "rule": inc.rule,
                "severity": inc.severity,
                "start": inc.start_iso,
                "duration_sec": inc.duration_sec,
                "evidence": inc.evidence,
                "top_offenders_by_iops": inc.top_offenders_by_iops[:5],
                "top_offenders_by_cpu": inc.top_offenders_by_cpu[:5],
                "offline_hint": truncate_text(inc.offline_hint, 200),
            }
            for inc in payload.anomaly_incidents
        ],
        "top_10_by_cpu": [
            {
                "pid": p.pid,
                "name": p.name,
                "parent_chain": p.parent_chain,
                "cmdline": truncate_text(p.cmdline, 160),
                "equiv_cores_avg": p.equiv_cores_avg,
                "whole_machine_pct_avg": p.whole_machine_pct_avg,
                "peak_cpu_pct": p.peak_cpu_pct,
                "peak_rss_mb": p.peak_rss_mb,
                "access_status": p.access_status,
            }
            for p in payload.top_10_by_cpu
        ],
        "top_10_by_iops": [
            {
                "pid": p.pid,
                "name": p.name,
                "total_iops": p.total_iops,
                "total_read_iops": p.total_read_iops,
                "total_write_iops": p.total_write_iops,
                "total_io_mb": p.total_io_mb,
                "access_status": p.access_status,
            }
            for p in payload.top_10_by_iops
        ],
        "attached_raw_csv_files": list(ATTACHED_CSV_NAMES),
    }

    if mask_sensitive:
        summary = mask_payload_for_ai(summary)

    # Enforce character budget by progressively shortening long fields/history.
    serialized = json.dumps(summary, ensure_ascii=False, indent=2)
    if len(serialized) > max_chars:
        for p in summary["top_10_by_cpu"]:
            p["cmdline"] = truncate_text(p.get("cmdline"), 80)
        for inc in summary["anomaly_incidents"]:
            inc["offline_hint"] = truncate_text(inc.get("offline_hint"), 100)
            inc["top_offenders_by_iops"] = inc["top_offenders_by_iops"][:3]
            inc["top_offenders_by_cpu"] = inc["top_offenders_by_cpu"][:3]
        serialized = json.dumps(summary, ensure_ascii=False, indent=2)

    while len(serialized) > max_chars and len(summary["anomaly_incidents"]) > 5:
        summary["anomaly_incidents"].pop(0)
        serialized = json.dumps(summary, ensure_ascii=False, indent=2)

    if len(serialized) > max_chars:
        summary["anomaly_incidents"] = summary["anomaly_incidents"][-3:]

    return summary


def _write_rows_csv(
    path: Path, columns: list[str], rows: list[sqlite3.Row]
) -> Path:
    # utf-8-sig ensures Microsoft Excel renders Traditional Chinese cleanly.
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([row[col] for col in columns])
    return path


def _table_columns(db: MetricsDatabase, name: str) -> list[str]:
    return [
        str(r[1])
        for r in db.connection.execute(f"PRAGMA table_info({name});").fetchall()
    ]


def export_ai_bundle(
    db: MetricsDatabase,
    payload: ReportPayload,
    output_dir: Path | str,
    *,
    mask_sensitive: bool = False,
) -> AiBundleResult:
    """Export ``ai_context_summary.json`` (v1.2) plus 3 raw CSV files."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    start_ts = payload.analysis_window.start_ts
    end_ts = payload.analysis_window.end_ts

    summary_dict = build_ai_context_summary(
        payload, mask_sensitive=mask_sensitive
    )
    summary_text = json.dumps(summary_dict, ensure_ascii=False, indent=2) + "\n"
    summary_path = out_dir / "ai_context_summary.json"
    summary_path.write_text(summary_text, encoding="utf-8")

    sys_cols = _table_columns(db, "system_metrics")
    sys_rows = db.query_system_metrics(start_ts, end_ts)
    sys_csv = _write_rows_csv(
        out_dir / "raw_system_metrics.csv", sys_cols, sys_rows
    )

    proc_cols = _table_columns(db, "v_process_metrics_full")
    proc_rows = db.query_process_metrics_full(start_ts, end_ts)
    proc_csv = _write_rows_csv(
        out_dir / "raw_process_metrics.csv", proc_cols, proc_rows
    )

    ev_cols = _table_columns(db, "anomaly_events")
    ev_rows = db.query_anomaly_events(start_ts, end_ts)
    ev_csv = _write_rows_csv(
        out_dir / "raw_anomaly_events.csv", ev_cols, ev_rows
    )

    return AiBundleResult(
        output_dir=out_dir,
        summary_json_path=summary_path,
        system_csv_path=sys_csv,
        process_csv_path=proc_csv,
        anomaly_csv_path=ev_csv,
        summary_char_count=len(summary_text),
    )
