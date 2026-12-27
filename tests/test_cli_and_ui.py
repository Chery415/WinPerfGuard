"""Phase 4 tests: tray icons, daemon isolation, and dual-process concurrent export."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time

from winperfguard.config import AppConfig, resolve_app_paths, save_config
from winperfguard.storage import MetricsDatabase
from winperfguard.ui.tray_app import create_status_icon


def _subprocess_env() -> dict[str, str]:
    env = os.environ.copy()
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
    return env


def test_tray_status_icons_green_and_yellow() -> None:
    ok_img = create_status_icon(False, size=32)
    warn_img = create_status_icon(True, size=32)
    assert ok_img.mode == "RGBA" and ok_img.size == (32, 32)
    assert warn_img.mode == "RGBA" and warn_img.size == (32, 32)
    # Center pixels must clearly differ between green (OK) and amber (anomaly)
    assert ok_img.getpixel((16, 16)) != warn_img.getpixel((16, 16))
    assert ok_img.getpixel((16, 16))[1] > ok_img.getpixel((16, 16))[0]
    assert warn_img.getpixel((16, 16))[0] > warn_img.getpixel((16, 16))[2]


def test_daemon_import_isolation() -> None:
    code = (
        "import sys; sys.path.insert(0, 'src'); "
        "import winperfguard.main, winperfguard.ui.tray_app; "
        "forbidden = {'tkinter','docx','fpdf','pandas','numpy','matplotlib',"
        "'scipy','PyQt5','PyQt6','PySide6','wmi','win32com','weasyprint',"
        "'winperfguard.analyzer','winperfguard.exporter',"
        "'winperfguard.ui.export_dialog'}; "
        "hit = sorted(forbidden & set(sys.modules)); "
        "assert not hit, f'Forbidden daemon imports: {hit}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_dual_process_concurrent_daemon_and_export_cli(tmp_path: Path) -> None:
    data_dir = tmp_path / "daemon_data"
    out_dir = tmp_path / "exports"
    paths = resolve_app_paths(app_dir=tmp_path, data_dir=data_dir)
    paths.ensure_dirs()
    save_config(AppConfig(sampling_interval_sec=5, gpu_monitor_enabled=False), paths)

    env = _subprocess_env()
    # Launch daemon subprocess in headless mode for 2 ticks (10s max, typically ~5s)
    daemon_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "winperfguard",
            "--daemon",
            "--no-tray",
            "--max-ticks",
            "2",
            "--data-dir",
            str(data_dir),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    # Wait until at least 1 tick is committed to SQLite WAL
    deadline = time.monotonic() + 15.0
    seeded = False
    while time.monotonic() < deadline:
        if paths.db_path.exists():
            try:
                with MetricsDatabase(paths.db_path, read_only=True) as ro_db:
                    if ro_db.get_latest_system_metric() is not None:
                        seeded = True
                        break
            except Exception:
                pass
        time.sleep(0.15)
    assert seeded, "Daemon failed to write initial APP_START tick."

    # Concurrently run headless export worker against the live WAL DB (T-04 / T-05)
    export_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "winperfguard",
            "--export-cli",
            "--data-dir",
            str(data_dir),
            "--out",
            str(out_dir),
            "--formats",
            "html,docx,pdf,md,ai",
            "--mask-sensitive",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert export_proc.returncode == 0, export_proc.stderr or export_proc.stdout
    manifest = json.loads(export_proc.stdout)
    assert manifest["total_samples"] >= 1
    assert len(manifest["files"]) == 8  # html, docx, pdf, md, json, 3 csv

    for fpath in manifest["files"]:
        p = Path(fpath)
        assert p.exists() and p.stat().st_size > 0
        if p.suffix == ".pdf":
            assert p.read_bytes().startswith(b"%PDF")

    # Wait for daemon to finish cleanly
    _out, err = daemon_proc.communicate(timeout=20)
    assert daemon_proc.returncode == 0, err

    with MetricsDatabase(paths.db_path, read_only=True) as ro_db:
        rows = ro_db.query_system_metrics(0, int(time.time()) + 60)
        assert len(rows) == 2
        assert rows[0]["marker_flag"] == "APP_START"
        assert rows[0]["boot_time"] is not None
        # BUG-12: APP_START tick must already have aligned process_metrics rows
        app_start_ts = int(rows[0]["timestamp"])
        start_procs = ro_db.query_process_metrics_full(app_start_ts, app_start_ts)
        assert len(start_procs) > 0
