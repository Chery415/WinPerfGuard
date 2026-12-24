"""Standalone CPU & IOPS stress simulator for WinPerfGuard T-02 / T-07 verification.

Usage:
    python tests/stress_4core_sim.py --cores 4 --duration 90
    python tests/stress_4core_sim.py --cores 0 --iops-dir ./tmp_iops --duration 60
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
from pathlib import Path
import time


def _cpu_burn_worker(end_time: float) -> None:
    x = 0
    while time.monotonic() < end_time:
        x = (x + 1) * 17 % 1_000_000_007


def _iops_worker(target_dir: str, end_time: float) -> None:
    base = Path(target_dir)
    base.mkdir(parents=True, exist_ok=True)
    idx = 0
    payload = b"W" * 4096
    while time.monotonic() < end_time:
        fpath = base / f"wpg_iops_{os.getpid()}_{idx % 64}.tmp"
        fpath.write_bytes(payload)
        _ = fpath.read_bytes()
        idx += 1
    for fpath in base.glob(f"wpg_iops_{os.getpid()}_*.tmp"):
        try:
            fpath.unlink(missing_ok=True)
        except OSError:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Simulate multi-core CPU saturation and/or high 4K IOPS load."
    )
    parser.add_argument("--cores", type=int, default=4, help="Number of busy CPU workers.")
    parser.add_argument("--duration", type=int, default=90, help="Duration in seconds.")
    parser.add_argument("--iops-dir", type=str, default="", help="Optional dir for 4K IOPS churn.")
    args = parser.parse_args()

    end_time = time.monotonic() + max(1, args.duration)
    procs: list[multiprocessing.Process] = []

    for _ in range(max(0, args.cores)):
        p = multiprocessing.Process(target=_cpu_burn_worker, args=(end_time,))
        p.start()
        procs.append(p)

    if args.iops_dir:
        p = multiprocessing.Process(target=_iops_worker, args=(args.iops_dir, end_time))
        p.start()
        procs.append(p)

    print(
        f"Started {max(0, args.cores)} CPU workers"
        + (f" + 1 IOPS worker ({args.iops_dir})" if args.iops_dir else "")
        + f" for {args.duration}s. PIDs: {[p.pid for p in procs]}"
    )
    for p in procs:
        p.join()
    print("Stress simulation finished cleanly.")


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
