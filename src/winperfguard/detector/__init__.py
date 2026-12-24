"""Sliding-window anomaly detection rules (A-G)."""

from winperfguard.detector.anomaly_engine import (
    RULE_A_MULTI_CORE,
    RULE_B_SINGLE_PROC,
    RULE_C_MEM_LEAK,
    RULE_D_THROTTLING,
    RULE_E_DISK_LATENCY,
    RULE_F_DPC_ISR,
    RULE_G_GPU_BOTTLENECK,
    AnomalyEngine,
    EvaluationResult,
)

__all__ = [
    "RULE_A_MULTI_CORE",
    "RULE_B_SINGLE_PROC",
    "RULE_C_MEM_LEAK",
    "RULE_D_THROTTLING",
    "RULE_E_DISK_LATENCY",
    "RULE_F_DPC_ISR",
    "RULE_G_GPU_BOTTLENECK",
    "AnomalyEngine",
    "EvaluationResult",
]
