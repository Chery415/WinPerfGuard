"""Phase 2 tests: live Windows 11 pdh.dll collector & two-stage GPU collector."""

from __future__ import annotations

import sys
import time

import pytest

from winperfguard.collector import (
    GpuCollector,
    PdhSystemCollector,
    aggregate_gpu_engine_items,
    aggregate_gpu_memory_items,
    parse_gpu_engine_key,
    parse_gpu_instance_pid,
)


def test_gpu_instance_parsing_and_aggregation() -> None:
    inst_a = "pid_1304_luid_0x00000000_0x0001346D_phys_0_eng_0_engtype_3D"
    inst_b = "pid_2048_luid_0x00000000_0x0001346D_phys_0_eng_0_engtype_3D"
    inst_c = "pid_1304_luid_0x00000000_0x0001346D_phys_0_eng_1_engtype_VideoDecode"

    assert parse_gpu_instance_pid(inst_a) == 1304
    assert parse_gpu_instance_pid("no_pid_here") is None
    assert parse_gpu_engine_key(inst_a) == (
        "0x00000000_0x0001346d",
        "0",
        "0",
        "3d",
    )

    total, per_pid = aggregate_gpu_engine_items(
        [
            (inst_a, 60.0),
            (inst_b, 35.0),
            (inst_c, 25.0),
            ("invalid_instance", 99.0),
            (inst_b, -5.0),
        ]
    )
    assert total == 95.0  # eng 0 3D = 60 + 35
    assert per_pid[1304] == 60.0  # max of (3D=60, VideoDecode=25)
    assert per_pid[2048] == 35.0

    mem = aggregate_gpu_memory_items(
        [
            ("pid_1304_luid_0x00000000_0x0001346D_phys_0", 4096.0),
            ("pid_1304_luid_0x00000000_0x0001373F_phys_0", 1024.0),
            ("pid_2048_luid_0x00000000_0x0001346D_phys_0", 0.0),
        ]
    )
    assert mem == {1304: 5120}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only PDH test")
def test_pdh_system_collector_live() -> None:
    with PdhSystemCollector() as col:
        assert col.is_open is True
        assert "cpu_perf_pct" in col.counter_names
        assert "disk_busy_pct" in col.counter_names
        assert "disk_avg_read_ms" in col.counter_names
        assert "disk_avg_write_ms" in col.counter_names
        assert "disk_avg_queue_len" in col.counter_names

        # Allow rate counters to accumulate a real interval
        time.sleep(0.5)
        snap = col.collect()
        assert snap.cpu_perf_pct is not None and snap.cpu_perf_pct >= 0.0
        assert snap.disk_busy_pct is not None and snap.disk_busy_pct >= 0.0
        assert snap.disk_avg_read_ms is not None and snap.disk_avg_read_ms >= 0.0
        assert snap.disk_avg_write_ms is not None and snap.disk_avg_write_ms >= 0.0
        assert snap.disk_avg_queue_len is not None and snap.disk_avg_queue_len >= 0.0

        col.reset_baseline()
    assert col.is_open is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only GPU PDH test")
def test_gpu_collector_disabled_and_live_two_stage() -> None:
    with GpuCollector(expand_threshold_pct=0.0, stage2_interval_sec=0.2) as gpu:
        # Disabled mode must hold zero handles and return None
        snap_off = gpu.collect(enabled=False)
        assert snap_off.gpu_total_pct is None
        assert snap_off.stage2_expanded is False
        assert gpu.stage1_handle_open is False
        assert gpu.open_temp_handle_count == 0

        # Warmup tick opens Stage 1 handle
        snap_warm = gpu.collect(enabled=True)
        assert snap_warm.gpu_total_pct is None
        assert gpu.stage1_handle_open is True
        assert gpu.open_temp_handle_count == 0

        # Second tick runs Stage 1 + Stage 2 (threshold=0.0 forces expansion)
        time.sleep(0.25)
        snap_on = gpu.collect(enabled=True)
        assert snap_on.gpu_total_pct is not None
        assert snap_on.stage2_expanded is True
        # Temporary Stage 2 query handle MUST be closed immediately
        assert gpu.open_temp_handle_count == 0

        # Turning off closes Stage 1 handle too
        snap_off_again = gpu.collect(enabled=False)
        assert snap_off_again.gpu_total_pct is None
        assert gpu.stage1_handle_open is False
        assert gpu.open_temp_handle_count == 0
