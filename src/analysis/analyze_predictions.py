#!/usr/bin/env python3
import csv
import math
import random
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


random.seed(42)

SAMPLE_SIZE = 200_000
TOP_N = 50
THRESHOLDS = [4.637, 10.0, 20.0, 30.0]


@dataclass
class RunningStats:
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    min_val: Optional[float] = None
    max_val: Optional[float] = None

    def update(self, value: float) -> None:
        self.count += 1
        if self.min_val is None or value < self.min_val:
            self.min_val = value
        if self.max_val is None or value > self.max_val:
            self.max_val = value
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)

    def std(self) -> Optional[float]:
        if self.count < 2:
            return None
        return math.sqrt(self.m2 / (self.count - 1))


def reservoir_sample(sample: List[float], value: float, seen: int) -> None:
    if len(sample) < SAMPLE_SIZE:
        sample.append(value)
        return
    j = random.randint(0, seen)
    if j < SAMPLE_SIZE:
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


def normalize_bool(value: str) -> str:
    val = value.strip().lower()
    if val == "true":
        return "true"
    if val == "false":
        return "false"
    if val == "":
        return "missing"
    return "other"


def parse_float(value: str) -> Optional[float]:
    value = value.strip()
    if value == "":
        return None
    try:
        return float(value)
    except ValueError:
        return None


def parse_int(value: str) -> Optional[int]:
    value = value.strip()
    if value == "":
        return None
    try:
        return int(value)
    except ValueError:
        try:
            return int(float(value))
        except ValueError:
            return None


def analyze_file(path: Path, name: str, track_unique: bool, max_rows: Optional[int]) -> Dict:
    csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
    stats = {
        "name": name,
        "path": str(path),
        "rows": 0,
        "missing_address": 0,
        "missing_z_total": 0,
        "missing_block_number": 0,
        "empty_bytecode": 0,
        "short_bytecode": 0,
        "missing_sighashes": 0,
        "negative_z_total": 0,
        "unique_address_count": None,
    }

    z_stats = RunningStats()
    block_stats = RunningStats()
    sighash_stats = RunningStats()

    z_sample: List[float] = []
    block_sample: List[float] = []
    sighash_sample: List[float] = []

    erc20_counts = Counter()
    erc721_counts = Counter()
    combo_counts = Counter()
    z_by_erc20 = defaultdict(RunningStats)
    z_by_erc721 = defaultdict(RunningStats)

    threshold_counts = {t: 0 for t in THRESHOLDS}
    threshold_erc20 = {t: Counter() for t in THRESHOLDS}
    threshold_erc721 = {t: Counter() for t in THRESHOLDS}

    top_heap: List[Tuple[float, str, str, str, Optional[int]]] = []

    addr_set = set() if track_unique else None

    with path.open(newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            return stats
        col_index = {name: idx for idx, name in enumerate(header)}

        def get(row, key):
            idx = col_index.get(key)
            if idx is None or idx >= len(row):
                return ""
            return row[idx]

        for row in reader:
            if max_rows is not None and stats["rows"] >= max_rows:
                break
            stats["rows"] += 1

            addr = get(row, "address").strip()
            if addr == "":
                stats["missing_address"] += 1
            elif addr_set is not None:
                addr_set.add(addr)

            bytecode = get(row, "bytecode").strip()
            if bytecode == "":
                stats["empty_bytecode"] += 1
            if len(bytecode) <= 2:
                stats["short_bytecode"] += 1

            sighashes = get(row, "function_sighashes").strip()
            if sighashes == "":
                stats["missing_sighashes"] += 1
                sighash_count = 0
            else:
                sighash_count = 1 + sighashes.count(",")
            sighash_stats.update(float(sighash_count))
            reservoir_sample(sighash_sample, float(sighash_count), sighash_stats.count - 1)

            erc20 = normalize_bool(get(row, "is_erc20"))
            erc721 = normalize_bool(get(row, "is_erc721"))
            erc20_counts[erc20] += 1
            erc721_counts[erc721] += 1
            combo_counts[(erc20, erc721)] += 1

            block_val = parse_int(get(row, "block_number"))
            if block_val is None:
                stats["missing_block_number"] += 1
            else:
                block_stats.update(float(block_val))
                reservoir_sample(block_sample, float(block_val), block_stats.count - 1)

            z_val = parse_float(get(row, "z_total"))
            if z_val is None:
                stats["missing_z_total"] += 1
            else:
                z_stats.update(z_val)
                reservoir_sample(z_sample, z_val, z_stats.count - 1)
                if z_val < 0:
                    stats["negative_z_total"] += 1
                z_by_erc20[erc20].update(z_val)
                z_by_erc721[erc721].update(z_val)
                for t in THRESHOLDS:
                    if z_val >= t:
                        threshold_counts[t] += 1
                        threshold_erc20[t][erc20] += 1
                        threshold_erc721[t][erc721] += 1
                item = (z_val, addr, erc20, erc721, block_val)
                if len(top_heap) < TOP_N:
                    top_heap.append(item)
                    if len(top_heap) == TOP_N:
                        top_heap.sort(key=lambda x: x[0])
                elif z_val > top_heap[0][0]:
                    top_heap[0] = item
                    top_heap.sort(key=lambda x: x[0])

    if addr_set is not None:
        stats["unique_address_count"] = len(addr_set)

    stats["z_stats"] = z_stats
    stats["block_stats"] = block_stats
    stats["sighash_stats"] = sighash_stats
    stats["z_sample"] = z_sample
    stats["block_sample"] = block_sample
    stats["sighash_sample"] = sighash_sample
    stats["erc20_counts"] = erc20_counts
    stats["erc721_counts"] = erc721_counts
    stats["combo_counts"] = combo_counts
    stats["z_by_erc20"] = z_by_erc20
    stats["z_by_erc721"] = z_by_erc721
    stats["threshold_counts"] = threshold_counts
    stats["threshold_erc20"] = threshold_erc20
    stats["threshold_erc721"] = threshold_erc721
    stats["top_heap"] = sorted(top_heap, key=lambda x: x[0], reverse=True)

    return stats


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Analyze obfuscation prediction CSVs.")
    parser.add_argument("--only", action="append", default=[], help="Dataset name to include (avalanche, polygon, results).")
    parser.add_argument("--max-rows", type=int, default=None, help="Optional row limit per dataset for quick sampling.")
    args = parser.parse_args()

    files = [
        ("avalanche", Path("deduplicated_avalanche_pred.csv"), True),
        ("polygon", Path("deduplicated_polygon_pred.csv"), True),
        ("results", Path("deduplicated_results_pred.csv"), False),
    ]

    summary_rows = []
    threshold_rows = []
    type_rows = []
    combo_rows = []
    block_rows = []
    top_rows = []
    sampling_meta = []

    selected = files
    if args.only:
        allow = set(args.only)
        selected = [entry for entry in files if entry[0] in allow]

    for name, path, track_unique in selected:
        stats = analyze_file(path, name, track_unique, args.max_rows)

        z_q = quantiles(stats["z_sample"], [0.5, 0.9, 0.95, 0.99])
        b_q = quantiles(stats["block_sample"], [0.5, 0.9, 0.99])
        s_q = quantiles(stats["sighash_sample"], [0.5, 0.9, 0.99])

        summary_rows.append({
            "dataset": name,
            "rows": stats["rows"],
            "unique_address_count": stats["unique_address_count"],
            "missing_address": stats["missing_address"],
            "missing_z_total": stats["missing_z_total"],
            "missing_block_number": stats["missing_block_number"],
            "empty_bytecode": stats["empty_bytecode"],
            "short_bytecode": stats["short_bytecode"],
            "missing_sighashes": stats["missing_sighashes"],
            "negative_z_total": stats["negative_z_total"],
            "z_min": stats["z_stats"].min_val,
            "z_max": stats["z_stats"].max_val,
            "z_mean": stats["z_stats"].mean,
            "z_std": stats["z_stats"].std(),
            "z_p50_sample": z_q[0.5],
            "z_p90_sample": z_q[0.9],
            "z_p95_sample": z_q[0.95],
            "z_p99_sample": z_q[0.99],
            "sighash_min": stats["sighash_stats"].min_val,
            "sighash_max": stats["sighash_stats"].max_val,
            "sighash_mean": stats["sighash_stats"].mean,
            "sighash_std": stats["sighash_stats"].std(),
            "sighash_p50_sample": s_q[0.5],
            "sighash_p90_sample": s_q[0.9],
            "sighash_p99_sample": s_q[0.99],
        })

        block_rows.append({
            "dataset": name,
            "block_min": stats["block_stats"].min_val,
            "block_max": stats["block_stats"].max_val,
            "block_mean": stats["block_stats"].mean,
            "block_std": stats["block_stats"].std(),
            "block_p50_sample": b_q[0.5],
            "block_p90_sample": b_q[0.9],
            "block_p99_sample": b_q[0.99],
        })

        for t in THRESHOLDS:
            threshold_rows.append({
                "dataset": name,
                "threshold": t,
                "count_ge": stats["threshold_counts"][t],
                "share_ge": (stats["threshold_counts"][t] / stats["rows"]) if stats["rows"] else None,
            })
            for cat, count in stats["threshold_erc20"][t].items():
                type_rows.append({
                    "dataset": name,
                    "threshold": t,
                    "type": "erc20",
                    "category": cat,
                    "count_ge": count,
                })
            for cat, count in stats["threshold_erc721"][t].items():
                type_rows.append({
                    "dataset": name,
                    "threshold": t,
                    "type": "erc721",
                    "category": cat,
                    "count_ge": count,
                })

        for cat, count in stats["erc20_counts"].items():
            type_rows.append({
                "dataset": name,
                "threshold": None,
                "type": "erc20_total",
                "category": cat,
                "count": count,
            })
        for cat, count in stats["erc721_counts"].items():
            type_rows.append({
                "dataset": name,
                "threshold": None,
                "type": "erc721_total",
                "category": cat,
                "count": count,
            })
        for (erc20, erc721), count in stats["combo_counts"].items():
            combo_rows.append({
                "dataset": name,
                "erc20": erc20,
                "erc721": erc721,
                "count": count,
            })

        for z_val, addr, erc20, erc721, block_val in stats["top_heap"]:
            top_rows.append({
                "dataset": name,
                "address": addr,
                "z_total": z_val,
                "erc20": erc20,
                "erc721": erc721,
                "block_number": block_val,
            })

        sampling_meta.append({
            "dataset": name,
            "z_sample_size": len(stats["z_sample"]),
            "block_sample_size": len(stats["block_sample"]),
            "sighash_sample_size": len(stats["sighash_sample"]),
            "row_limit": args.max_rows,
        })

    data_dir = Path("Agent/data")
    data_dir.mkdir(parents=True, exist_ok=True)

    def write_csv(path: Path, rows: List[Dict]):
        if not rows:
            return
        fields = sorted({k for row in rows for k in row.keys()})
        with path.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)

    write_csv(data_dir / "summary_stats.csv", summary_rows)
    write_csv(data_dir / "threshold_counts.csv", threshold_rows)
    write_csv(data_dir / "type_breakdown.csv", type_rows)
    write_csv(data_dir / "combo_breakdown.csv", combo_rows)
    write_csv(data_dir / "block_summary.csv", block_rows)
    write_csv(data_dir / "top_z_samples.csv", top_rows)

    with (data_dir / "sampling_meta.json").open("w") as f:
        import json
        json.dump(sampling_meta, f, indent=2)


if __name__ == "__main__":
    main()
