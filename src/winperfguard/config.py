"""Configuration management and path resolution for WinPerfGuard v1.2.

Uses Python standard library only so it stays safe to import from both
``--daemon`` and ``--export-ui`` / ``--export-worker`` processes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any

VALID_AUTO_START_METHODS = frozenset(
    {"NONE", "HKCU_RUN", "STARTUP_LNK", "TASK_SCHEDULER"}
)
PORTABLE_FLAG_NAME = "portable.flag"
APP_DIR_NAME = "WinPerfGuard"
CONFIG_FILENAME = "config.json"
DB_FILENAME = "winperfguard.db"


def _clamp_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def _clamp_float(value: Any, default: float, minimum: float) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, parsed)


def _as_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off"}:
            return False
    return default


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value)


@dataclass
class AppConfig:
    """User-configurable runtime settings (offline & GPU-off by default)."""

    sampling_interval_sec: int = 15
    retention_days: int = 14
    gpu_monitor_enabled: bool = False
    auto_start_enabled: bool = False
    auto_start_method: str = "NONE"
    process_filter_cpu_pct: float = 0.1
    process_filter_rss_mb: float = 50.0
    process_filter_iops: int = 50
    record_all_processes_during_anomaly: bool = True
    ai_api_enabled: bool = False
    ai_provider: str = "none"
    ai_api_base_url: str = ""
    ai_api_key: str = ""
    ai_model: str = ""
    ai_mask_sensitive_info: bool = True
    last_export_dir: str = ""

    def __post_init__(self) -> None:
        self.sampling_interval_sec = _clamp_int(
            self.sampling_interval_sec, 15, 5, 300
        )
        self.retention_days = _clamp_int(self.retention_days, 14, 1, 90)
        self.gpu_monitor_enabled = _as_bool(self.gpu_monitor_enabled, False)
        self.auto_start_enabled = _as_bool(self.auto_start_enabled, False)
        method = _as_str(self.auto_start_method, "NONE").strip().upper()
        self.auto_start_method = (
            method if method in VALID_AUTO_START_METHODS else "NONE"
        )
        self.process_filter_cpu_pct = _clamp_float(
            self.process_filter_cpu_pct, 0.1, 0.0
        )
        self.process_filter_rss_mb = _clamp_float(
            self.process_filter_rss_mb, 50.0, 0.0
        )
        self.process_filter_iops = _clamp_int(
            self.process_filter_iops, 50, 0, 1_000_000_000
        )
        self.record_all_processes_during_anomaly = _as_bool(
            self.record_all_processes_during_anomaly, True
        )
        self.ai_api_enabled = _as_bool(self.ai_api_enabled, False)
        self.ai_provider = _as_str(self.ai_provider, "none").strip() or "none"
        self.ai_api_base_url = _as_str(self.ai_api_base_url, "").strip()
        self.ai_api_key = _as_str(self.ai_api_key, "")
        self.ai_model = _as_str(self.ai_model, "").strip()
        self.ai_mask_sensitive_info = _as_bool(
            self.ai_mask_sensitive_info, True
        )
        self.last_export_dir = _as_str(self.last_export_dir, "")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppConfig:
        valid_keys = {f.name for f in fields(cls)}
        filtered = {k: v for k, v in data.items() if k in valid_keys}
        return cls(**filtered)


@dataclass(frozen=True)
class AppPaths:
    """Resolved filesystem paths for application data, config, DB, and logs."""

    app_dir: Path
    data_dir: Path
    is_portable: bool

    @property
    def config_path(self) -> Path:
        return self.data_dir / CONFIG_FILENAME

    @property
    def db_path(self) -> Path:
        return self.data_dir / DB_FILENAME

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def default_export_dir(self) -> Path:
        return self.data_dir / "exports"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)


def _default_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def resolve_app_paths(
    app_dir: Path | str | None = None,
    data_dir: Path | str | None = None,
) -> AppPaths:
    """Resolve application and data directories.

    Resolution order for ``data_dir``:
    1. Explicit ``data_dir`` argument.
    2. ``<app_dir>/data`` when ``<app_dir>/portable.flag`` exists.
    3. ``%LOCALAPPDATA%\\WinPerfGuard`` (fallback: ``~/AppData/Local/WinPerfGuard``).
    """
    resolved_app_dir = (
        Path(app_dir).resolve() if app_dir is not None else _default_app_dir()
    )

    if data_dir is not None:
        resolved_data_dir = Path(data_dir).resolve()
        is_portable = (resolved_app_dir / PORTABLE_FLAG_NAME).exists()
    elif (resolved_app_dir / PORTABLE_FLAG_NAME).exists():
        resolved_data_dir = resolved_app_dir / "data"
        is_portable = True
    else:
        local_app_data = os.environ.get("LOCALAPPDATA")
        base_dir = (
            Path(local_app_data)
            if local_app_data
            else Path.home() / "AppData" / "Local"
        )
        resolved_data_dir = base_dir / APP_DIR_NAME
        is_portable = False

    return AppPaths(
        app_dir=resolved_app_dir,
        data_dir=resolved_data_dir,
        is_portable=is_portable,
    )


def _backup_corrupt_config(config_path: Path) -> None:
    backup_path = config_path.with_name(f"{config_path.name}.corrupt")
    try:
        shutil.copy2(config_path, backup_path)
    except OSError:
        pass


def load_config(paths: AppPaths | None = None) -> AppConfig:
    """Load configuration from ``config.json``; fall back to defaults safely."""
    resolved = paths or resolve_app_paths()
    config_path = resolved.config_path
    if not config_path.exists():
        return AppConfig()

    try:
        raw_text = config_path.read_text(encoding="utf-8")
        payload = json.loads(raw_text)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        _backup_corrupt_config(config_path)
        return AppConfig()

    if not isinstance(payload, dict):
        _backup_corrupt_config(config_path)
        return AppConfig()

    return AppConfig.from_dict(payload)


def save_config(config: AppConfig, paths: AppPaths | None = None) -> Path:
    """Atomically write configuration as UTF-8 JSON."""
    resolved = paths or resolve_app_paths()
    resolved.data_dir.mkdir(parents=True, exist_ok=True)
    config_path = resolved.config_path

    content = json.dumps(config.to_dict(), ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=".config_", suffix=".tmp", dir=str(resolved.data_dir)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, config_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return config_path
