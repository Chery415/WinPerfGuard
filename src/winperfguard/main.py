"""Unified WinPerfGuard v1.3 entrypoint with strict dual-process isolation.

Each mode lazily imports ONLY the modules it needs so ``--daemon`` NEVER loads
``tkinter``, ``python-docx``, ``fpdf2``, ``winperfguard.analyzer``, or
``winperfguard.exporter``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing
import sys
import time
from typing import Sequence

from winperfguard import __version__
from winperfguard.config import resolve_app_paths


def _safe_print(text: str) -> None:
    if sys.stdout is not None:
        try:
            sys.stdout.write(text + "\n")
            sys.stdout.flush()
        except OSError:
            pass


def _mutex_name_for_paths(data_dir_override: str | None) -> str:
    if not data_dir_override:
        return r"Local\WinPerfGuard_v1_3_Daemon_Mutex"
    digest = hashlib.sha256(data_dir_override.lower().encode("utf-8")).hexdigest()[:12]
    return rf"Local\WinPerfGuard_v1_3_Daemon_{digest}"


def _run_daemon(args: argparse.Namespace) -> int:
    from winperfguard.os_integration import SingleInstanceMutex
    from winperfguard.ui.tray_app import DaemonController, TrayApplication

    paths = resolve_app_paths(data_dir=args.data_dir)
    mutex = SingleInstanceMutex(name=_mutex_name_for_paths(args.data_dir))
    if not mutex.acquire():
        return 0

    try:
        if args.no_tray:
            controller = DaemonController(paths)
            controller.start_shutdown_watcher()
            try:
                controller.run_loop(max_ticks=args.max_ticks)
            finally:
                controller.shutdown()
            return 0

        app = TrayApplication(paths)
        return app.run()
    finally:
        mutex.release()


def _run_export_cli(args: argparse.Namespace) -> int:
    from winperfguard.ui.export_dialog import run_export_job

    paths = resolve_app_paths(data_dir=args.data_dir)
    now_ts = int(time.time())
    end_ts = int(args.end) if args.end is not None else now_ts
    start_ts = int(args.start) if args.start is not None else (end_ts - 86400)
    out_dir = args.out or str(paths.default_export_dir)
    formats = [item.strip() for item in args.formats.split(",") if item.strip()]

    if args.no_redact:
        mask_sensitive: bool | None = False
    elif args.mask_sensitive:
        mask_sensitive = True
    else:
        mask_sensitive = None

    manifest = run_export_job(
        paths,
        start_ts,
        end_ts,
        out_dir,
        formats,
        mask_sensitive=mask_sensitive,
    )
    _safe_print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="WinPerfGuard",
        description="WinPerfGuard v1.3 — Windows 11 lightweight performance monitor",
    )
    parser.add_argument("--version", action="store_true", help="Print version and exit.")
    parser.add_argument("--data-dir", type=str, default=None, help="Override data directory.")

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--daemon", action="store_true", help="Run background monitor daemon.")
    mode.add_argument("--export-ui", action="store_true", help="Open report/AI export dialog.")
    mode.add_argument("--settings-ui", action="store_true", help="Open settings dialog.")
    mode.add_argument("--status-ui", action="store_true", help="Open live status viewer.")
    mode.add_argument(
        "--export-cli",
        "--export-worker",
        dest="export_cli",
        action="store_true",
        help="Run headless export worker and print JSON manifest.",
    )

    parser.add_argument("--no-tray", action="store_true", help="Run daemon loop without system tray.")
    parser.add_argument("--max-ticks", type=int, default=None, help="Stop daemon after N ticks.")
    parser.add_argument("--mode", choices=("report", "ai"), default="report", help="Export dialog mode.")
    parser.add_argument("--start", type=int, default=None, help="Export window start epoch seconds.")
    parser.add_argument("--end", type=int, default=None, help="Export window end epoch seconds.")
    parser.add_argument("--out", type=str, default=None, help="Export output directory.")
    parser.add_argument(
        "--formats",
        type=str,
        default="html,docx,pdf,md,ai",
        help="Comma-separated export formats: html,docx,pdf,md,ai",
    )
    parser.add_argument(
        "--mask-sensitive",
        action="store_true",
        help="Force masking usernames and user-profile paths in exported JSON/CSV (default on).",
    )
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable username and user-profile path redaction in exported JSON/CSV (local debugging only).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    multiprocessing.freeze_support()
    args = build_parser().parse_args(argv)

    if args.version:
        _safe_print(f"WinPerfGuard {__version__}")
        return 0

    if args.export_cli:
        return _run_export_cli(args)

    if args.export_ui:
        from winperfguard.ui.export_dialog import run_export_dialog

        return run_export_dialog(resolve_app_paths(data_dir=args.data_dir), mode=args.mode)

    if args.settings_ui:
        from winperfguard.ui.export_dialog import run_settings_dialog

        return run_settings_dialog(resolve_app_paths(data_dir=args.data_dir))

    if args.status_ui:
        from winperfguard.ui.export_dialog import run_status_dialog

        return run_status_dialog(resolve_app_paths(data_dir=args.data_dir))

    return _run_daemon(args)


if __name__ == "__main__":
    raise SystemExit(main())
