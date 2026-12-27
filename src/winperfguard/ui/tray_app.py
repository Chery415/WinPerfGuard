"""Daemon-safe system tray UI and background sampling controller.

Strictly avoids importing ``tkinter``, ``python-docx``, ``fpdf2``,
``winperfguard.analyzer``, or ``winperfguard.exporter``.
"""

from __future__ import annotations

from collections.abc import Callable
import logging
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

from PIL import Image, ImageDraw
import pystray

from winperfguard.collector import SystemSampler
from winperfguard.config import AppConfig, AppPaths, load_config, save_config
from winperfguard.detector import AnomalyEngine
from winperfguard.os_integration import (
    CREATE_NO_WINDOW,
    AutoStartManager,
    ShutdownWatcher,
)
from winperfguard.storage import (
    MetricsDatabase,
    run_retention_cleanup,
    should_run_daily_cleanup,
)

LOGGER = logging.getLogger("winperfguard.daemon")

_COLOR_OK = (22, 163, 74, 255)      # green #16a34a
_COLOR_WARN = (234, 179, 8, 255)    # amber #eab308
_COLOR_BORDER = (30, 41, 59, 255)   # slate #1e293b


def create_status_icon(has_anomaly: bool, size: int = 32) -> Image.Image:
    """Draw a crisp 32x32 green/yellow status indicator icon."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(1, size // 12)
    fill = _COLOR_WARN if has_anomaly else _COLOR_OK
    draw.ellipse(
        (pad, pad, size - pad - 1, size - pad - 1),
        fill=fill,
        outline=_COLOR_BORDER,
        width=max(1, size // 16),
    )
    # Subtle highlight dot for readability on dark/light taskbars
    hi_r = max(2, size // 6)
    hi_x = size // 3
    hi_y = size // 3
    draw.ellipse(
        (hi_x - hi_r // 2, hi_y - hi_r // 2, hi_x + hi_r, hi_y + hi_r),
        fill=(255, 255, 255, 110),
    )
    return img


def build_child_command(
    extra_args: list[str], data_dir: Path | None = None
) -> list[str]:
    """Build command line to spawn a separate WinPerfGuard child process."""
    base = (
        [sys.executable]
        if getattr(sys, "frozen", False)
        else [sys.executable, "-m", "winperfguard"]
    )
    if data_dir is not None:
        base.extend(["--data-dir", str(data_dir)])
    base.extend(extra_args)
    return base


def _spawn_child(
    extra_args: list[str], data_dir: Path | None = None
) -> subprocess.Popen[bytes] | None:
    cmd = build_child_command(extra_args, data_dir=data_dir)
    env = os.environ.copy()
    if not getattr(sys, "frozen", False):
        src_dir = str(Path(__file__).resolve().parents[2])
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
    try:
        return subprocess.Popen(
            cmd,
            env=env,
            creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
            close_fds=True,
        )
    except OSError as exc:
        LOGGER.error("Failed to spawn child %s: %s", cmd, exc)
        return None


def _file_mtime(path: Path) -> float | None:
    try:
        return path.stat().st_mtime
    except OSError:
        return None


class DaemonController:
    """Runs the 15-second dual-track sampling loop with safe shutdown."""

    def __init__(
        self,
        paths: AppPaths,
        config: AppConfig | None = None,
        *,
        on_status_change: Callable[[bool, str], None] | None = None,
        on_stop_tray: Callable[[], None] | None = None,
    ) -> None:
        self.paths = paths
        self.paths.ensure_dirs()
        self.config = config if config is not None else load_config(paths)
        self._config_mtime = _file_mtime(paths.config_path)

        self.autostart = AutoStartManager()
        self.db = MetricsDatabase(paths.db_path)
        self.db.initialize()
        self.sampler = SystemSampler(self.config)
        self.engine = AnomalyEngine()

        self._on_status_change = on_status_change
        self._on_stop_tray = on_stop_tray

        self._stop_event = threading.Event()
        self._shutdown_lock = threading.Lock()
        self._shut_down = False
        self._loop_thread: threading.Thread | None = None
        self._watcher: ShutdownWatcher | None = None
        self._last_cleanup_ts: float | None = None

        self.has_anomaly = False
        self.latest_summary = "WinPerfGuard v1.3 — 啟動中..."
        self.tick_count = 0

    def _reload_config_if_changed(self) -> None:
        mtime = _file_mtime(self.paths.config_path)
        if mtime is not None and mtime != self._config_mtime:
            self._config_mtime = mtime
            self.config = load_config(self.paths)
            self.sampler.config = self.config

    def _format_tooltip(
        self,
        cpu_total: float,
        mem_pct: float,
        perf_pct: float | None,
        active_rules: set[str],
    ) -> str:
        status = (
            f"異常({len(active_rules)})" if active_rules else "正常"
        )
        perf_str = f"{perf_pct:.0f}%" if perf_pct is not None else "N/A"
        tip = (
            f"WinPerfGuard v1.3 [{status}]\n"
            f"CPU {cpu_total:.1f}% | 效能 {perf_str} | RAM {mem_pct:.1f}%"
        )
        # Windows NotifyIcon tooltip limit is 128 chars
        return tip[:127]

    def run_tick(self, *, marker_flag: str | None = None) -> None:
        """Execute one sampling, evaluation, storage, and retention tick."""
        self._reload_config_if_changed()
        force_all = (
            self.engine.has_active_anomaly
            and self.config.record_all_processes_during_anomaly
        )
        tick = self.sampler.collect_tick(
            marker_flag=marker_flag,
            force_all_processes=force_all,
        )
        eval_res = self.engine.evaluate(tick, db=self.db)

        procs_to_write = (
            tick.all_processes
            if (
                eval_res.has_active_anomaly
                and self.config.record_all_processes_during_anomaly
            )
            else tick.filtered_processes
        )
        self.db.write_tick_batch(tick.system, procs_to_write)
        self.tick_count += 1

        new_anomaly = eval_res.has_active_anomaly
        new_summary = self._format_tooltip(
            tick.system.cpu_total_pct,
            tick.system.mem_pct,
            tick.system.cpu_perf_pct,
            eval_res.active_rules,
        )
        changed = (new_anomaly != self.has_anomaly) or (
            new_summary != self.latest_summary
        )
        self.has_anomaly = new_anomaly
        self.latest_summary = new_summary
        if changed and self._on_status_change is not None:
            try:
                self._on_status_change(new_anomaly, new_summary)
            except Exception:
                pass

        if should_run_daily_cleanup(self._last_cleanup_ts):
            try:
                run_retention_cleanup(
                    self.db, retention_days=self.config.retention_days
                )
                self._last_cleanup_ts = time.time()
            except Exception as exc:
                LOGGER.warning("Retention cleanup failed: %s", exc)

    def run_loop(self, max_ticks: int | None = None) -> None:
        """Blocking loop intended for ``--no-tray`` or a background thread."""
        # Warm up system, PDH, and per-process baselines so APP_START tick is aligned.
        try:
            self.sampler.warmup_baselines()
        except Exception as exc:
            LOGGER.warning("Baseline warm-up error: %s", exc)
        if self._stop_event.wait(timeout=0.5):
            return

        first = True
        while not self._stop_event.is_set():
            started = time.monotonic()
            try:
                self.run_tick(marker_flag="APP_START" if first else None)
            except Exception as exc:
                LOGGER.exception("Sampling tick error: %s", exc)
            first = False

            if max_ticks is not None and self.tick_count >= max_ticks:
                break

            interval = float(self.config.sampling_interval_sec)
            elapsed = time.monotonic() - started
            wait_sec = max(0.05, interval - elapsed)
            if self._stop_event.wait(timeout=wait_sec):
                break

    def start_shutdown_watcher(self) -> None:
        if self._watcher is None:
            self._watcher = ShutdownWatcher(on_shutdown=self.shutdown)
            self._watcher.start(timeout=3.0)

    def start_background(self, max_ticks: int | None = None) -> None:
        if self._loop_thread is not None and self._loop_thread.is_alive():
            return
        self.start_shutdown_watcher()
        self._loop_thread = threading.Thread(
            target=self.run_loop,
            kwargs={"max_ticks": max_ticks},
            name="WPG-SamplerLoop",
            daemon=True,
        )
        self._loop_thread.start()

    def shutdown(self) -> None:
        """Idempotently stop sampling, checkpoint WAL, and release handles."""
        with self._shutdown_lock:
            if self._shut_down:
                return
            self._shut_down = True

        self._stop_event.set()
        if (
            self._loop_thread is not None
            and self._loop_thread.is_alive()
            and threading.current_thread() is not self._loop_thread
        ):
            self._loop_thread.join(timeout=5.0)

        try:
            self.db.wal_checkpoint("TRUNCATE")
        except Exception:
            pass
        try:
            self.sampler.close()
        except Exception:
            pass
        try:
            self.db.close()
        except Exception:
            pass
        if self._watcher is not None:
            try:
                self._watcher.stop(timeout=2.0)
            except Exception:
                pass
            self._watcher = None

        if self._on_stop_tray is not None:
            try:
                self._on_stop_tray()
            except Exception:
                pass


class TrayApplication:
    """Windows 11 System Tray frontend wired to ``DaemonController``."""

    def __init__(self, paths: AppPaths, config: AppConfig | None = None) -> None:
        self.paths = paths
        self._icon_ok = create_status_icon(False)
        self._icon_warn = create_status_icon(True)
        self._last_anomaly = False

        self.controller = DaemonController(
            paths,
            config=config,
            on_status_change=self._handle_status_change,
            on_stop_tray=self._stop_icon,
        )
        self.icon = pystray.Icon(
            name="WinPerfGuard",
            icon=self._icon_ok,
            title="WinPerfGuard v1.3 — 啟動中...",
            menu=self._build_menu(),
        )

    def _autostart_label(self, _item: pystray.MenuItem) -> str:
        status = self.controller.autostart.get_status()
        if status.enabled:
            return f"開機自動啟動（{status.method}）"
        return "開機自動啟動（未啟用）"

    def _autostart_checked(self, _item: pystray.MenuItem) -> bool:
        return self.controller.autostart.get_status().enabled

    def _toggle_autostart(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        current = self.controller.autostart.get_status()
        cfg = load_config(self.paths)
        if current.enabled:
            self.controller.autostart.disable()
            cfg.auto_start_enabled = False
            cfg.auto_start_method = "NONE"
        else:
            exe_target = (
                Path(sys.executable)
                if getattr(sys, "frozen", False)
                else Path(sys.executable)
            )
            args = (
                "--daemon"
                if getattr(sys, "frozen", False)
                else "-m winperfguard --daemon"
            )
            res = self.controller.autostart.enable(exe_target, args=args)
            cfg.auto_start_enabled = res.enabled
            cfg.auto_start_method = res.method
        save_config(cfg, self.paths)
        self.controller.config = cfg

    def _open_data_dir(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        self.paths.ensure_dirs()
        try:
            os.startfile(str(self.paths.data_dir))
        except OSError:
            pass

    def _exit_app(self, _icon: pystray.Icon, _item: pystray.MenuItem) -> None:
        self.controller.shutdown()

    def _build_menu(self) -> pystray.Menu:
        data_dir = self.paths.data_dir
        return pystray.Menu(
            pystray.MenuItem(
                "即時狀態檢視",
                lambda _i, _m: _spawn_child(["--status-ui"], data_dir=data_dir),
                default=True,
            ),
            pystray.MenuItem(
                "匯出分析報告...",
                lambda _i, _m: _spawn_child(
                    ["--export-ui", "--mode", "report"], data_dir=data_dir
                ),
            ),
            pystray.MenuItem(
                "匯出 AI 資料包...",
                lambda _i, _m: _spawn_child(
                    ["--export-ui", "--mode", "ai"], data_dir=data_dir
                ),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "設定...",
                lambda _i, _m: _spawn_child(["--settings-ui"], data_dir=data_dir),
            ),
            pystray.MenuItem(
                self._autostart_label,
                self._toggle_autostart,
                checked=self._autostart_checked,
            ),
            pystray.MenuItem("開啟資料目錄", self._open_data_dir),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("結束程式", self._exit_app),
        )

    def _handle_status_change(self, has_anomaly: bool, summary: str) -> None:
        self.icon.title = summary
        if has_anomaly != self._last_anomaly:
            self._last_anomaly = has_anomaly
            self.icon.icon = self._icon_warn if has_anomaly else self._icon_ok

    def _stop_icon(self) -> None:
        try:
            self.icon.stop()
        except Exception:
            pass

    def run(self) -> int:
        self.controller.start_background()
        try:
            self.icon.run()
        finally:
            self.controller.shutdown()
        return 0
