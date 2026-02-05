#!/usr/bin/env python3
"""
Compute cross-chain distribution and tail statistics from model outputs.
Outputs chain-level stats, ERC/proxy ratios, and tail bytecode reuse.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd


DATASETS = {
    "BSC": "deduplicated_results_pred.csv",
    "Polygon": "deduplicated_polygon_pred.csv",
    "Avalanche": "deduplicated_avalanche_pred.csv",
}

PROXY_PREFIX = "363d3d373d3d3d363d73"
PROXY_SUFFIX = "5af43d82803e903d91602b57fd5bf3"


def to_bool_series(series: pd.Series) -> pd.Series:
    return series.fillna("").astype(str).str.lower().isin(["true", "1", "yes"])


def hash_bytecode(bytecode: str) -> str:
    if not bytecode:
        return ""
    h = hashlib.blake2b(bytecode.encode("ascii"), digest_size=8).digest()
    return h.hex()


def compute_basic_stats(
    path: Path,
    bins: np.ndarray,
    tail_z: float,
    chunksize: int,
) -> Tuple[np.ndarray, int, float, float, int, int, int, int]:
    hist = np.zeros(len(bins) - 1, dtype=np.int64)
    total = 0
    z_min = None
    z_max = None
    erc20_total = 0
    erc721_total = 0
    tail_total = 0
    tail_erc20 = 0
    tail_erc721 = 0

    usecols = ["z_total", "is_erc20", "is_erc721"]
    for chunk in pd.read_csv(path, usecols=usecols, chunksize=chunksize):
        z_vals = chunk["z_total"].to_numpy(dtype=np.float64, copy=False)
        valid = np.isfinite(z_vals)
        if not valid.any():
            continue
        z_vals = z_vals[valid]
        total += len(z_vals)
        z_min = float(np.min(z_vals)) if z_min is None else min(z_min, float(np.min(z_vals)))
        z_max = float(np.max(z_vals)) if z_max is None else max(z_max, float(np.max(z_vals)))

        hist += np.histogram(z_vals, bins=bins)[0]

        erc20_mask = to_bool_series(chunk.loc[valid, "is_erc20"])
        erc721_mask = to_bool_series(chunk.loc[valid, "is_erc721"])
        erc20_total += int(erc20_mask.sum())
        erc721_total += int(erc721_mask.sum())

        tail_mask = z_vals >= tail_z
        if tail_mask.any():
            tail_total += int(tail_mask.sum())
            tail_erc20 += int(erc20_mask[tail_mask].sum())
            tail_erc721 += int(erc721_mask[tail_mask].sum())

    return hist, total, z_min, z_max, erc20_total, erc721_total, tail_total, tail_erc20, tail_erc721


def compute_proxy_and_hash(
    path: Path,
    tail_z: float,
    chunksize: int,
    compute_reuse: bool,
) -> Tuple[int, int, set[str]]:
    proxy_total = 0
    tail_proxy = 0
    tail_hashes: set[str] = set()

    usecols = ["z_total", "bytecode"]
    for chunk in pd.read_csv(path, usecols=usecols, chunksize=chunksize):
        z_vals = chunk["z_total"].to_numpy(dtype=np.float64, copy=False)
        valid = np.isfinite(z_vals)
        if not valid.any():
            continue
        z_vals = z_vals[valid]

        bytecode = chunk.loc[valid, "bytecode"].fillna("").astype(str).str.lower()
        proxy_mask = bytecode.str.contains(PROXY_PREFIX, regex=False) & bytecode.str.contains(PROXY_SUFFIX, regex=False)
        proxy_total += int(proxy_mask.sum())

        tail_mask = z_vals >= tail_z
        if tail_mask.any():
            tail_proxy += int(proxy_mask[tail_mask].sum())
            if compute_reuse:
                tail_bytecode = bytecode[tail_mask]
                for bc in tail_bytecode:
                    if not bc:
                        continue
                    tail_hashes.add(hash_bytecode(bc))

    return proxy_total, tail_proxy, tail_hashes


def quantile_from_hist(hist: np.ndarray, bins: np.ndarray, q: float) -> float:
    total = hist.sum()
    if total == 0:
        return float("nan")
    target = total * q
    cumsum = np.cumsum(hist)
    idx = int(np.searchsorted(cumsum, target, side="right"))
    idx = min(idx, len(bins) - 2)
    return float(bins[idx])


def count_ge_from_hist(hist: np.ndarray, bins: np.ndarray, threshold: float) -> int:
    idx = int(np.searchsorted(bins, threshold, side="right")) - 1
    idx = max(idx, 0)
    return int(hist[idx:].sum())


def write_csv(path: Path, rows: List[Dict], fieldnames: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute chain-level statistics and tail reuse.")
    parser.add_argument("--tail-z", type=float, default=10.0)
    parser.add_argument("--hist-min", type=float, default=0.0)
    parser.add_argument("--hist-max", type=float, default=30.0)
    parser.add_argument("--hist-step", type=float, default=0.01)
    parser.add_argument("--chunksize", type=int, default=200_000)
    parser.add_argument("--out-dir", default="Agent/data")
    args = parser.parse_args()

    bins = np.arange(args.hist_min, args.hist_max + args.hist_step, args.hist_step)
    out_dir = Path(args.out_dir)

    chain_stats: List[Dict] = []
    chain_ratios: List[Dict] = []
    hist_by_chain: Dict[str, np.ndarray] = {}
    tail_hashes_by_chain: Dict[str, set[str]] = {}

    for chain, path_str in DATASETS.items():
        path = Path(path_str)
        hist, total, z_min, z_max, erc20_total, erc721_total, tail_total, tail_erc20, tail_erc721 = compute_basic_stats(
            path=path,
            bins=bins,
            tail_z=args.tail_z,
            chunksize=args.chunksize,
        )
        proxy_total, tail_proxy, tail_hashes = compute_proxy_and_hash(
            path=path,
            tail_z=args.tail_z,
            chunksize=max(10_000, args.chunksize // 10),
            compute_reuse=True,
        )
        stats = {
            "chain": chain,
            "total_contracts": total,
            "z_min": z_min if z_min is not None else "",
            "z_max": z_max if z_max is not None else "",
        }
        ratios = {
            "chain": chain,
            "total_contracts": total,
            "erc20_pct": (erc20_total / total) if total else 0.0,
            "erc721_pct": (erc721_total / total) if total else 0.0,
            "proxy_pct": (proxy_total / total) if total else 0.0,
            "tail_z_threshold": args.tail_z,
            "tail_count": tail_total,
            "tail_pct": (tail_total / total) if total else 0.0,
            "tail_erc20_pct": (tail_erc20 / tail_total) if tail_total else 0.0,
            "tail_erc721_pct": (tail_erc721 / tail_total) if tail_total else 0.0,
            "tail_proxy_pct": (tail_proxy / tail_total) if tail_total else 0.0,
        }
        hist_by_chain[chain] = hist
        tail_hashes_by_chain[chain] = tail_hashes

        stats.update({
            "z_median": quantile_from_hist(hist, bins, 0.5),
            "z_p90": quantile_from_hist(hist, bins, 0.9),
            "z_p95": quantile_from_hist(hist, bins, 0.95),
            "z_p99": quantile_from_hist(hist, bins, 0.99),
            "z_p999": quantile_from_hist(hist, bins, 0.999),
        })
        stats["p99_count"] = count_ge_from_hist(hist, bins, stats["z_p99"])
        stats["p99_pct"] = (stats["p99_count"] / stats["total_contracts"]) if stats["total_contracts"] else 0.0
        stats["p999_count"] = count_ge_from_hist(hist, bins, stats["z_p999"])
        stats["p999_pct"] = (stats["p999_count"] / stats["total_contracts"]) if stats["total_contracts"] else 0.0

        chain_stats.append(stats)
        chain_ratios.append(ratios)

    write_csv(
        out_dir / "chain_zstats.csv",
        chain_stats,
        [
            "chain",
            "total_contracts",
            "z_min",
            "z_max",
            "z_median",
            "z_p90",
            "z_p95",
            "z_p99",
            "z_p999",
            "p99_count",
            "p99_pct",
            "p999_count",
            "p999_pct",
        ],
    )

    write_csv(
        out_dir / "chain_erc_proxy_stats.csv",
        chain_ratios,
        [
            "chain",
            "total_contracts",
            "erc20_pct",
            "erc721_pct",
            "proxy_pct",
            "tail_z_threshold",
            "tail_count",
            "tail_pct",
            "tail_erc20_pct",
            "tail_erc721_pct",
            "tail_proxy_pct",
        ],
    )

    reuse_rows: List[Dict] = []
    chains = list(tail_hashes_by_chain.keys())
    for i in range(len(chains)):
        for j in range(i + 1, len(chains)):
            c1, c2 = chains[i], chains[j]
            s1, s2 = tail_hashes_by_chain[c1], tail_hashes_by_chain[c2]
            inter = len(s1 & s2)
            union = len(s1 | s2)
            reuse_rows.append({
                "chain_pair": f"{c1}-{c2}",
                "tail_z_threshold": args.tail_z,
                "unique_hashes_chain_a": len(s1),
                "unique_hashes_chain_b": len(s2),
                "intersection": inter,
                "jaccard": (inter / union) if union else 0.0,
            })

    write_csv(
        out_dir / "cross_chain_tail_reuse_stats.csv",
        reuse_rows,
        [
            "chain_pair",
            "tail_z_threshold",
            "unique_hashes_chain_a",
            "unique_hashes_chain_b",
            "intersection",
            "jaccard",
        ],
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
