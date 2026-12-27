"""AI secondary-analysis bundle exporter (Schema v1.3 JSON + 3 raw CSVs)."""

from __future__ import annotations

import csv
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any

from winperfguard.analyzer.ai_provider import mask_payload_for_ai
from winperfguard.exporter.base import (
    ProcessSummaryItem,
    ReportPayload,
    mask_sensitive_text,
    mask_username_value,
    truncate_text,
)
from winperfguard.storage.db import MetricsDatabase

MAX_SUMMARY_CHARS = 30_000
MAX_INCIDENTS_IN_SUMMARY = 20
ATTACHED_CSV_NAMES = [
    "raw_system_metrics.csv",
    "raw_process_metrics.csv",
    "raw_anomaly_events.csv",
]
_SEVERITY_RANK = {"CRITICAL": 3, "WARNING": 2, "INFO": 1}
_REDUNDANT_EVIDENCE_KEYS = frozenset(
    {"top_offenders", "top_offenders_by_iops", "target_process"}
)


@dataclass(frozen=True)
class AiBundleResult:
    """Paths and size metadata for an exported AI analysis bundle."""

    output_dir: Path
    summary_json_path: Path
    system_csv_path: Path
    process_csv_path: Path
    anomaly_csv_path: Path
    summary_char_count: int


def _serialize_io_rank_item(p: ProcessSummaryItem) -> dict[str, Any]:
    return {
        "boot_session_id": p.boot_session_id,
        "pid": p.pid,
        "name": p.name,
        "exe_path": p.exe_path,
        "samples_seen": p.samples_seen,
        "total_io_ops": p.total_io_ops,
        "total_read_ops": p.total_read_ops,
        "total_write_ops": p.total_write_ops,
        "avg_iops": p.avg_iops,
        "total_io_mb": p.total_io_mb,
        "avg_bytes_per_op": p.avg_bytes_per_op,
        "access_status": p.access_status,
    }


def _clean_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    """Remove keys duplicated by top-level incident offender fields (BUG-15)."""
    return {
        k: v
        for k, v in evidence.items()
        if k not in _REDUNDANT_EVIDENCE_KEYS
    }


def build_ai_context_summary(
    payload: ReportPayload,
    *,
    mask_sensitive: bool = True,
    max_chars: int = MAX_SUMMARY_CHARS,
    max_incidents: int = MAX_INCIDENTS_IN_SUMMARY,
) -> dict[str, Any]:
    """Construct compact Schema v1.3 JSON dictionary capped under ``max_chars``."""
    kpi = payload.executive_kpis

    # BUG-05: Sort incidents by severity priority (CRITICAL > WARNING > INFO), then newest first.
    total_incidents = len(payload.anomaly_incidents)
    by_severity: dict[str, int] = {}
    for inc in payload.anomaly_incidents:
        sev_key = inc.severity.upper()
        by_severity[sev_key] = by_severity.get(sev_key, 0) + 1

    sorted_incidents = sorted(
        payload.anomaly_incidents,
        key=lambda inc: (
            _SEVERITY_RANK.get(inc.severity.upper(), 0),
            inc.start_ts,
            inc.event_id,
        ),
        reverse=True,
    )
    selected_incidents = sorted_incidents[: max(1, max_incidents)]

    incident_dicts: list[dict[str, Any]] = []
    for inc in selected_incidents:
        entry: dict[str, Any] = {
            "event_id": inc.event_id,
            "rule": inc.rule,
            "severity": inc.severity,
            "start": inc.start_iso,
            "end": inc.end_iso,
            "duration_sec": inc.duration_sec,
            "started_before_window": inc.started_before_window,
            "evidence": _clean_evidence(inc.evidence),
            "top_offenders_by_cpu": inc.top_offenders_by_cpu[:5],
            "top_offenders_by_iops": inc.top_offenders_by_iops[:3],
            "offline_hint": truncate_text(inc.offline_hint, 200),
        }
        if inc.target_process is not None:
            entry["target_process"] = inc.target_process
        incident_dicts.append(entry)

    anomaly_summary: dict[str, Any] = {
        "total_incidents_count": total_incidents,
        "included_incidents_count": len(incident_dicts),
        "incidents_truncated": len(incident_dicts) < total_incidents,
        "by_severity": by_severity,
    }

    summary: dict[str, Any] = {
        "schema_version": "1.3",
        "schema_notes": {
            "process_io_columns": "per-tick non-negative delta (already diffed by collector)",
            "cpu_whole_machine_pct": "0-100% normalized across all logical cores",
            "cpu_single_core_pct": "0-100% * logical_cores (100% = 1 full core)",
        },
        "host_profile": payload.host_profile.to_dict(),
        "analysis_window": {
            "start_iso": payload.analysis_window.start_iso,
            "end_iso": payload.analysis_window.end_iso,
            "total_samples": payload.analysis_window.total_samples,
            "wake_gaps": payload.analysis_window.wake_gaps,
            "reboot_count": payload.analysis_window.reboot_count,
            "gaps": [g.to_dict() for g in payload.analysis_window.gaps],
        },
        "executive_kpis": {
            "avg_total_cpu_pct": kpi.avg_total_cpu_pct,
            "peak_total_cpu_pct": kpi.peak_total_cpu_pct,
            "max_simultaneous_cores_over_90": kpi.max_simultaneous_cores_over_90,
            "unattributed_system_cpu_avg_pct": kpi.unattributed_system_cpu_avg_pct,
            "min_cpu_perf_pct_on_ac": kpi.min_cpu_perf_pct_on_ac,
            "avg_mem_pct": kpi.avg_mem_pct,
            "peak_mem_pct": kpi.peak_mem_pct,
            "p95_disk_latency_ms": kpi.p95_disk_latency_ms,
            "max_avg_disk_queue_len": kpi.max_avg_disk_queue_len,
            "max_dpc_isr_pct": kpi.max_dpc_isr_pct,
            "min_sys_drive_free_pct": kpi.min_sys_drive_free_pct,
            "sys_drive_free_pct": kpi.sys_drive_free_pct,
        },
        "session_summaries": [s.to_dict() for s in payload.session_summaries],
        "anomaly_summary": anomaly_summary,
        "anomaly_incidents": incident_dicts,
        "top_10_by_cpu": [
            {
                "boot_session_id": p.boot_session_id,
                "pid": p.pid,
                "name": p.name,
                "exe_path": p.exe_path,
                "parent_chain": p.parent_chain,
                "cmdline": truncate_text(p.cmdline, 160),
                "samples_seen": p.samples_seen,
                "window_total_samples": p.window_total_samples,
                "whole_machine_pct_avg": p.whole_machine_pct_avg,
                "active_equiv_cores_avg": p.active_equiv_cores_avg,
                "peak_single_core_pct": p.peak_single_core_pct,
                "peak_whole_machine_pct": p.peak_whole_machine_pct,
                "peak_rss_mb": p.peak_rss_mb,
                "access_status": p.access_status,
            }
            for p in payload.top_10_by_cpu
        ],
        "top_10_by_iops": [
            _serialize_io_rank_item(p) for p in payload.top_10_by_iops
        ],
        "top_10_by_io_bytes": [
            _serialize_io_rank_item(p) for p in payload.top_10_by_io_bytes
        ],
        "attached_raw_csv_files": list(ATTACHED_CSV_NAMES),
    }

    if mask_sensitive:
        summary = mask_payload_for_ai(summary)

    # Enforce character budget while ALWAYS preserving highest-severity incidents first.
    serialized = json.dumps(summary, ensure_ascii=False, indent=2)
    if len(serialized) > max_chars:
        for p in summary["top_10_by_cpu"]:
            p["cmdline"] = truncate_text(p.get("cmdline"), 80)
        for inc in summary["anomaly_incidents"]:
            inc["offline_hint"] = truncate_text(inc.get("offline_hint"), 100)
            inc["top_offenders_by_iops"] = inc["top_offenders_by_iops"][:3]
            inc["top_offenders_by_cpu"] = inc["top_offenders_by_cpu"][:3]
        serialized = json.dumps(summary, ensure_ascii=False, indent=2)

    # Pop from the tail (lowest severity / oldest) when over budget.
    while len(serialized) > max_chars and len(summary["anomaly_incidents"]) > 1:
        summary["anomaly_incidents"].pop()
        summary["anomaly_summary"]["included_incidents_count"] = len(
            summary["anomaly_incidents"]
        )
        summary["anomaly_summary"]["incidents_truncated"] = (
            len(summary["anomaly_incidents"]) < total_incidents
        )
        serialized = json.dumps(summary, ensure_ascii=False, indent=2)

    return summary


def _mask_csv_cell(col: str, val: Any) -> Any:
    if val is None or not isinstance(val, str):
        return val
    col_lower = col.lower()
    if col_lower in {"username", "user", "account"}:
        return mask_username_value(val)
    if col_lower == "evidence_json":
        try:
            parsed = json.loads(val)
            masked = mask_payload_for_ai(parsed)
            return json.dumps(masked, ensure_ascii=False)
        except (ValueError, TypeError):
            return mask_sensitive_text(val)
    return mask_sensitive_text(val)


def _write_rows_csv(
    path: Path,
    columns: list[str],
    rows: list[sqlite3.Row],
    *,
    mask_sensitive: bool = True,
) -> Path:
    # utf-8-sig ensures Microsoft Excel renders Traditional Chinese cleanly.
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        for row in rows:
            if mask_sensitive:
                writer.writerow([_mask_csv_cell(col, row[col]) for col in columns])
            else:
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
    mask_sensitive: bool = True,
) -> AiBundleResult:
    """Export ``ai_context_summary.json`` (v1.3) plus 3 raw CSV files (redacted by default)."""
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
        out_dir / "raw_system_metrics.csv",
        sys_cols,
        sys_rows,
        mask_sensitive=mask_sensitive,
    )

    proc_cols = _table_columns(db, "v_process_metrics_full")
    proc_rows = db.query_process_metrics_full(start_ts, end_ts)
    proc_csv = _write_rows_csv(
        out_dir / "raw_process_metrics.csv",
        proc_cols,
        proc_rows,
        mask_sensitive=mask_sensitive,
    )

    ev_cols = _table_columns(db, "anomaly_events")
    ev_rows = db.query_anomaly_events(start_ts, end_ts)
    ev_csv = _write_rows_csv(
        out_dir / "raw_anomaly_events.csv",
        ev_cols,
        ev_rows,
        mask_sensitive=mask_sensitive,
    )

    return AiBundleResult(
        output_dir=out_dir,
        summary_json_path=summary_path,
        system_csv_path=sys_csv,
        process_csv_path=proc_csv,
        anomaly_csv_path=ev_csv,
        summary_char_count=len(summary_text),
    )
