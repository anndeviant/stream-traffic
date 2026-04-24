from __future__ import annotations

import math
from typing import Iterable

import numpy as np

BINS_LIMITS = [15, 31, 63, 127, 255, 511, 1024]

FEATURE_COLUMNS = [
    "duration",
    "bytes",
    "bytes_rev",
    "packets",
    "packets_rev",
    "ppi_len",
    "ppi_duration",
    "ppi_roundtrips",
    "src_sizes_mean",
    "src_sizes_std",
    "src_sizes_skew",
    "src_sizes_kurt",
    "dst_sizes_mean",
    "dst_sizes_std",
    "dst_sizes_skew",
    "dst_sizes_kurt",
    "src_ipt_mean",
    "src_ipt_std",
    "src_ipt_skew",
    "src_ipt_kurt",
    "dst_ipt_mean",
    "dst_ipt_std",
    "dst_ipt_skew",
    "dst_ipt_kurt",
]


def _sanitize_hist(hist: Iterable[int] | None, expected_len: int = 8) -> list[int]:
    if hist is None:
        return [0] * expected_len

    values = [int(max(0, x)) for x in list(hist)[:expected_len]]
    if len(values) < expected_len:
        values.extend([0] * (expected_len - len(values)))
    return values


def _representative_values_from_hist(hist: list[int], limits: list[int]) -> np.ndarray:
    # Use bin centers for finite bins and a conservative overflow representative.
    reps: list[float] = []
    low = 0.0
    for high in limits:
        reps.append((low + float(high)) / 2.0)
        low = float(high)
    reps.append(float(limits[-1]) * 1.5)

    expanded: list[float] = []
    for idx, count in enumerate(hist):
        if count <= 0:
            continue
        expanded.extend([reps[idx]] * count)

    return np.asarray(expanded, dtype=float)


def _moment_stats_from_hist(
    hist: Iterable[int] | None, limits: list[int]
) -> tuple[float, float, float, float]:
    cleaned_hist = _sanitize_hist(hist)
    values = _representative_values_from_hist(cleaned_hist, limits)

    if values.size == 0:
        return 0.0, 0.0, 0.0, 0.0

    mean = float(np.mean(values))
    std = float(np.std(values))

    if std <= 1e-12:
        return mean, 0.0, 0.0, 0.0

    centered = (values - mean) / std
    skew = float(np.mean(centered**3))
    kurt = float(np.mean(centered**4) - 3.0)

    if not math.isfinite(skew):
        skew = 0.0
    if not math.isfinite(kurt):
        kurt = 0.0

    return mean, std, skew, kurt


def extract_feature_vector(flow_record: dict) -> dict[str, float]:
    src_sizes_stats = _moment_stats_from_hist(
        flow_record.get("phist_src_sizes"), BINS_LIMITS
    )
    dst_sizes_stats = _moment_stats_from_hist(
        flow_record.get("phist_dst_sizes"), BINS_LIMITS
    )
    src_ipt_stats = _moment_stats_from_hist(
        flow_record.get("phist_src_ipt"), BINS_LIMITS
    )
    dst_ipt_stats = _moment_stats_from_hist(
        flow_record.get("phist_dst_ipt"), BINS_LIMITS
    )

    feature_map: dict[str, float] = {
        "duration": float(flow_record.get("duration", 0.0) or 0.0),
        "bytes": float(flow_record.get("bytes", 0.0) or 0.0),
        "bytes_rev": float(flow_record.get("bytes_rev", 0.0) or 0.0),
        "packets": float(flow_record.get("packets", 0.0) or 0.0),
        "packets_rev": float(flow_record.get("packets_rev", 0.0) or 0.0),
        "ppi_len": float(flow_record.get("ppi_len", 0.0) or 0.0),
        "ppi_duration": float(flow_record.get("ppi_duration", 0.0) or 0.0),
        "ppi_roundtrips": float(flow_record.get("ppi_roundtrips", 0.0) or 0.0),
        "src_sizes_mean": src_sizes_stats[0],
        "src_sizes_std": src_sizes_stats[1],
        "src_sizes_skew": src_sizes_stats[2],
        "src_sizes_kurt": src_sizes_stats[3],
        "dst_sizes_mean": dst_sizes_stats[0],
        "dst_sizes_std": dst_sizes_stats[1],
        "dst_sizes_skew": dst_sizes_stats[2],
        "dst_sizes_kurt": dst_sizes_stats[3],
        "src_ipt_mean": src_ipt_stats[0],
        "src_ipt_std": src_ipt_stats[1],
        "src_ipt_skew": src_ipt_stats[2],
        "src_ipt_kurt": src_ipt_stats[3],
        "dst_ipt_mean": dst_ipt_stats[0],
        "dst_ipt_std": dst_ipt_stats[1],
        "dst_ipt_skew": dst_ipt_stats[2],
        "dst_ipt_kurt": dst_ipt_stats[3],
    }

    return feature_map
