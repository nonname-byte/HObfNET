#!/usr/bin/env python3
import csv
import hashlib
import math
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np


random.seed(42)

SAMPLE_SIZE = 200_000
BYTECODE_MIN_LEN = 3  # "0x" is length 2
HASH_BYTES = 8


@dataclass
class RunningStats:
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0

    def update(self, value: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)

    def std(self) -> Optional[float]:
        if self.count < 2:
            return None
        return math.sqrt(self.m2 / (self.count - 1))


def reservoir_sample(sample: List[float], value: float, seen: int, size: int) -> None:
    if len(sample) < size:
        sample.append(value)
        return
    j = random.randint(0, seen)
    if j < size:
        sample[j] = value


def quantiles(values: List[float], probs: List[float]) -> Dict[float, Optional[float]]:
    if not values:
        return {p: None for p in probs}
    values = sorted(values)
    n = len(values)
    out = {}
    for p in probs:
        if p <= 0:
            out[p] = values[0]
            continue
        if p >= 1:
            out[p] = values[-1]
            continue
        idx = (n - 1) * p
        low = int(math.floor(idx))
        high = int(math.ceil(idx))
        if low == high:
            out[p] = values[low]
        else:
            frac = idx - low
            out[p] = values[low] * (1 - frac) + values[high] * frac
    return out


def ks_distance(x: List[float], y: List[float]) -> Optional[float]:
    if not x or not y:
        return None
    x = np.sort(np.asarray(x))
    y = np.sort(np.asarray(y))
    n = len(x)
    m = len(y)
    i = 0
    j = 0
    d = 0.0
    while i < n and j < m:
        if x[i] <= y[j]:
            i += 1
        else:
            j += 1
        d = max(d, abs(i / n - j / m))
    d = max(d, abs(1 - j / m), abs(1 - i / n))
    return d


def ks_pvalue(d: Optional[float], n: int, m: int) -> Optional[float]:
    if d is None or n == 0 or m == 0:
        return None
    en = math.sqrt(n * m / (n + m))
    p = 2 * math.exp(-2 * (d * en) ** 2)
    return min(1.0, max(0.0, p))


def cohen_d(mean_a: float, std_a: Optional[float], n_a: int,
            mean_b: float, std_b: Optional[float], n_b: int) -> Optional[float]:
    if std_a is None or std_b is None or n_a < 2 or n_b < 2:
        return None
    pooled = ((n_a - 1) * std_a ** 2 + (n_b - 1) * std_b ** 2) / (n_a + n_b - 2)
    if pooled <= 0:
        return None
    return (mean_a - mean_b) / math.sqrt(pooled)


def hash_bytecode(bytecode: str) -> int:
    h = hashlib.blake2b(bytecode.encode("ascii"), digest_size=HASH_BYTES).digest()
    return int.from_bytes(h, "big")


def parse_float(value: str) -> Optional[float]:
    value = value.strip()
    if value == "":
        return None
    try:
        return float(value)
    except ValueError:
        return None


def bytecode_length(bytecode: str) -> Optional[int]:
    if not bytecode:
        return None
    if bytecode.startswith("0x"):
        if len(bytecode) <= 2:
            return 0
        return (len(bytecode) - 2) // 2
    return len(bytecode) // 2


def sighash_count(sig: str) -> int:
    sig = sig.strip()
    if sig == "":
        return 0
    return 1 + sig.count(",")


def scan_dataset(name: str, label: str, path: Path) -> Dict:
    csv.field_size_limit(min(2**31 - 1, 2**30))
    stats = {
        "dataset": name,
        "label": label,
        "rows_total": 0,
        "rows_with_bytecode": 0,
        "rows_short_bytecode": 0,
        "missing_z_total": 0,
        "missing_sighashes": 0,
    }
    z_stats = RunningStats()
    z_sample: List[float] = []
    z_seen = 0

    hash_set = set()
    hash_example = {}

    corr = {
        "n": 0,
        "sum_x": 0.0,
        "sum_y": 0.0,
        "sum_x2": 0.0,
        "sum_y2": 0.0,
        "sum_xy": 0.0,
    }
    corr_sig = {
        "n": 0,
        "sum_x": 0.0,
        "sum_y": 0.0,
        "sum_x2": 0.0,
        "sum_y2": 0.0,
        "sum_xy": 0.0,
    }

    with path.open(newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        col = {name: idx for idx, name in enumerate(header)}
        for row in reader:
            stats["rows_total"] += 1

            bytecode = row[col["bytecode"]].strip().lower()
            if len(bytecode) <= 2:
                stats["rows_short_bytecode"] += 1
            else:
                stats["rows_with_bytecode"] += 1
                h = hash_bytecode(bytecode)
                hash_set.add(h)
                if h not in hash_example:
                    hash_example[h] = row[col["address"]].strip()

            z_val = parse_float(row[col["z_total"]]) if "z_total" in col else None
            if z_val is None:
                stats["missing_z_total"] += 1
            else:
                z_stats.update(z_val)
                reservoir_sample(z_sample, z_val, z_seen, SAMPLE_SIZE)
                z_seen += 1

                b_len = bytecode_length(bytecode)
                if b_len is not None and b_len > 0:
                    corr["n"] += 1
                    corr["sum_x"] += z_val
                    corr["sum_y"] += b_len
                    corr["sum_x2"] += z_val * z_val
                    corr["sum_y2"] += b_len * b_len
                    corr["sum_xy"] += z_val * b_len

                sig = row[col["function_sighashes"]].strip()
                if sig == "":
                    stats["missing_sighashes"] += 1
                sig_count = sighash_count(sig)
                corr_sig["n"] += 1
                corr_sig["sum_x"] += z_val
                corr_sig["sum_y"] += sig_count
                corr_sig["sum_x2"] += z_val * z_val
                corr_sig["sum_y2"] += sig_count * sig_count
                corr_sig["sum_xy"] += z_val * sig_count

    stats["z_stats"] = z_stats
    stats["z_sample"] = z_sample
    stats["hash_set"] = hash_set
    stats["hash_example"] = hash_example
    stats["corr_bytecode"] = corr
    stats["corr_sighash"] = corr_sig
    return stats


def pearson_corr(acc: Dict) -> Optional[float]:
    n = acc["n"]
    if n < 2:
        return None
    num = n * acc["sum_xy"] - acc["sum_x"] * acc["sum_y"]
    den_x = n * acc["sum_x2"] - acc["sum_x"] ** 2
    den_y = n * acc["sum_y2"] - acc["sum_y"] ** 2
    if den_x <= 0 or den_y <= 0:
        return None
    return num / math.sqrt(den_x * den_y)


def main() -> None:
    datasets = [
        ("avalanche", "avalanche", Path("deduplicated_avalanche_pred.csv")),
        ("polygon", "polygon", Path("deduplicated_polygon_pred.csv")),
        ("results", "bsc", Path("deduplicated_results_pred.csv")),
    ]

    stats_list = []
    for name, label, path in datasets:
        stats_list.append(scan_dataset(name, label, path))

    # Summary per dataset
    summary_rows = []
    quantile_rows = []
    for stats in stats_list:
        z_q = quantiles(stats["z_sample"], [0.5, 0.9, 0.95, 0.99])
        summary_rows.append({
            "dataset": stats["dataset"],
            "label": stats["label"],
            "rows_total": stats["rows_total"],
            "rows_with_bytecode": stats["rows_with_bytecode"],
            "rows_short_bytecode": stats["rows_short_bytecode"],
            "unique_bytecode_hashes": len(stats["hash_set"]),
            "missing_z_total": stats["missing_z_total"],
            "missing_sighashes": stats["missing_sighashes"],
            "z_mean": stats["z_stats"].mean,
            "z_std": stats["z_stats"].std(),
            "z_sample_size": len(stats["z_sample"]),
            "corr_z_bytecode_len": pearson_corr(stats["corr_bytecode"]),
            "corr_z_sighash_count": pearson_corr(stats["corr_sighash"]),
        })
        quantile_rows.append({
            "dataset": stats["dataset"],
            "label": stats["label"],
            "sample_n": len(stats["z_sample"]),
            "p50": z_q[0.5],
            "p90": z_q[0.9],
            "p95": z_q[0.95],
            "p99": z_q[0.99],
        })

    # Pairwise Z distribution stats
    pair_rows = []
    for i in range(len(stats_list)):
        for j in range(i + 1, len(stats_list)):
            a = stats_list[i]
            b = stats_list[j]
            ks_d = ks_distance(a["z_sample"], b["z_sample"])
            p_val = ks_pvalue(ks_d, len(a["z_sample"]), len(b["z_sample"]))
            d = cohen_d(
                a["z_stats"].mean,
                a["z_stats"].std(),
                a["z_stats"].count,
                b["z_stats"].mean,
                b["z_stats"].std(),
                b["z_stats"].count,
            )
            pair_rows.append({
                "dataset_a": a["dataset"],
                "label_a": a["label"],
                "dataset_b": b["dataset"],
                "label_b": b["label"],
                "sample_n_a": len(a["z_sample"]),
                "sample_n_b": len(b["z_sample"]),
                "mean_a": a["z_stats"].mean,
                "mean_b": b["z_stats"].mean,
                "std_a": a["z_stats"].std(),
                "std_b": b["z_stats"].std(),
                "cohen_d": d,
                "ks_d": ks_d,
                "ks_p_approx": p_val,
            })

    # Cross-threshold shares
    thresholds = {}
    for stats in stats_list:
        z_q = quantiles(stats["z_sample"], [0.95, 0.99])
        thresholds[stats["dataset"]] = z_q
    cross_rows = []
    for stats in stats_list:
        data = np.asarray(stats["z_sample"])
        for src in stats_list:
            for q in (0.95, 0.99):
                val = thresholds[src["dataset"]][q]
                if val is None or data.size == 0:
                    share = None
                else:
                    share = float((data >= val).sum() / data.size)
                cross_rows.append({
                    "dataset": stats["dataset"],
                    "label": stats["label"],
                    "threshold_source": src["dataset"],
                    "threshold_label": src["label"],
                    "quantile": q,
                    "threshold_value": val,
                    "share_ge": share,
                })

    # Bytecode overlap
    overlap_rows = []
    for i in range(len(stats_list)):
        for j in range(i + 1, len(stats_list)):
            a = stats_list[i]
            b = stats_list[j]
            inter = a["hash_set"] & b["hash_set"]
            union = a["hash_set"] | b["hash_set"]
            overlap_rows.append({
                "dataset_a": a["dataset"],
                "label_a": a["label"],
                "dataset_b": b["dataset"],
                "label_b": b["label"],
                "unique_a": len(a["hash_set"]),
                "unique_b": len(b["hash_set"]),
                "intersection": len(inter),
                "union": len(union),
                "jaccard": (len(inter) / len(union)) if union else None,
                "share_a_in_b": (len(inter) / len(a["hash_set"])) if a["hash_set"] else None,
                "share_b_in_a": (len(inter) / len(b["hash_set"])) if b["hash_set"] else None,
            })

    # Shared hashes and examples
    sets = [stats["hash_set"] for stats in stats_list]
    shared_hashes = (sets[0] & sets[1]) | (sets[0] & sets[2]) | (sets[1] & sets[2])
    example_rows = []
    for h in sorted(shared_hashes):
        row = {
            "hash_hex": format(h, "016x"),
            "chains": "",
        }
        chains = []
        for stats in stats_list:
            key = f"example_{stats['dataset']}"
            if h in stats["hash_set"]:
                chains.append(stats["dataset"])
                row[key] = stats["hash_example"].get(h, "")
            else:
                row[key] = ""
        row["chains"] = ",".join(chains)
        example_rows.append(row)
        if len(example_rows) >= 200:
            break

    data_dir = Path("Agent/data")
    data_dir.mkdir(parents=True, exist_ok=True)

    def write_csv(path: Path, rows: List[Dict]) -> None:
        if not rows:
            return
        fields = sorted({k for row in rows for k in row.keys()})
        with path.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)

    write_csv(data_dir / "cross_chain_summary.csv", summary_rows)
    write_csv(data_dir / "z_quantiles_sample.csv", quantile_rows)
    write_csv(data_dir / "z_pairwise_stats.csv", pair_rows)
    write_csv(data_dir / "z_cross_thresholds.csv", cross_rows)
    write_csv(data_dir / "bytecode_reuse_overlaps.csv", overlap_rows)
    write_csv(data_dir / "bytecode_reuse_examples.csv", example_rows)


if __name__ == "__main__":
    main()
