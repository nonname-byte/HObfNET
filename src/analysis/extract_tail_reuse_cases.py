#!/usr/bin/env python3
"""
Extract cross-chain tail reuse cases (bytecode hash overlap) with sample addresses.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Dict, List

import csv


DATASETS = {
    "BSC": "deduplicated_results_pred.csv",
    "Polygon": "deduplicated_polygon_pred.csv",
    "Avalanche": "deduplicated_avalanche_pred.csv",
}

PROXY_PREFIX = "363d3d373d3d3d363d73"
PROXY_SUFFIX = "5af43d82803e903d91602b57fd5bf3"


def hash_bytecode(bytecode: str) -> str:
    if not bytecode:
        return ""
    h = hashlib.blake2b(bytecode.encode("ascii"), digest_size=8).digest()
    return h.hex()


def bytecode_len_bytes(bytecode: str) -> int:
    if not bytecode:
        return 0
    if bytecode.startswith("0x"):
        return max(0, (len(bytecode) - 2) // 2)
    return len(bytecode) // 2


def is_minimal_proxy(bytecode: str) -> bool:
    if not bytecode:
        return False
    if bytecode.startswith("0x"):
        bytecode = bytecode[2:]
    b = bytecode.lower()
    return (PROXY_PREFIX in b) and (PROXY_SUFFIX in b)


def to_bool(value: str) -> str:
    return "true" if str(value).strip().lower() in ["true", "1", "yes"] else "false"

def format_seconds(seconds: float) -> str:
    if seconds is None or seconds != seconds or seconds < 0:
        return "unknown"
    seconds = int(seconds)
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


def progress_bar(pct: float, width: int = 24) -> str:
    pct = max(0.0, min(100.0, pct))
    filled = int(round(pct / 100.0 * width))
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def maybe_log_progress(label: str, current_bytes: int, total_bytes: int, start_time: float, last_time: float, min_interval: float) -> float:
    now = time.time()
    if now - last_time < min_interval:
        return last_time
    elapsed = now - start_time
    if elapsed <= 0 or current_bytes <= 0:
        return now
    rate = current_bytes / elapsed
    eta = (total_bytes - current_bytes) / rate if rate > 0 else None
    pct = (current_bytes / total_bytes * 100) if total_bytes else 0.0
    print(
        f"[{label}] {progress_bar(pct)} {pct:5.1f}% ({current_bytes/1e9:.2f}GB/{total_bytes/1e9:.2f}GB) "
        f"rate={rate/1e6:.2f}MB/s eta={format_seconds(eta)}",
        flush=True,
    )
    return now


def count_tail_hashes(
    path: Path,
    tail_z: float,
    label: str,
    progress_interval: float,
    progress_rows: int,
) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    csv.field_size_limit(min(2**31 - 1, 2**30))
    total_bytes = os.path.getsize(path)
    start = time.time()
    last_log = start
    rows = 0
    bytes_read = 0

    with path.open("rb") as fb:
        header_line = fb.readline()
        bytes_read += len(header_line)
        if not header_line:
            return counts
        header = next(csv.reader([header_line.decode("utf-8", errors="ignore")]))
        col = {name: idx for idx, name in enumerate(header)}
        z_idx = col.get("z_total")
        bc_idx = col.get("bytecode")
        if z_idx is None or bc_idx is None:
            return counts

        while True:
            line = fb.readline()
            if not line:
                break
            bytes_read += len(line)
            rows += 1
            if progress_rows and rows % progress_rows == 0:
                last_log = maybe_log_progress(label, bytes_read, total_bytes, start, last_log, progress_interval)

            row = next(csv.reader([line.decode("utf-8", errors="ignore")]))
            if len(row) <= max(z_idx, bc_idx):
                continue
            try:
                z_val = float(row[z_idx])
            except ValueError:
                continue
            if z_val < tail_z:
                continue
            bc = (row[bc_idx] or "").lower()
            if not bc:
                continue
            h = hash_bytecode(bc)
            counts[h] = counts.get(h, 0) + 1

    maybe_log_progress(label, bytes_read, total_bytes, start, last_log, 0)
    return counts


def select_top_hashes(counts_by_chain: Dict[str, Dict[str, int]], top_n: int) -> List[str]:
    all_hashes = set()
    for counts in counts_by_chain.values():
        all_hashes.update(counts.keys())

    scored = []
    for h in all_hashes:
        present = 0
        total = 0
        for chain, counts in counts_by_chain.items():
            c = counts.get(h, 0)
            if c > 0:
                present += 1
                total += c
        if present >= 2:
            scored.append((total, h))

    scored.sort(reverse=True)
    return [h for _, h in scored[:top_n]]


def collect_samples(
    path: Path,
    chain: str,
    target_hashes: set[str],
    tail_z: float,
    max_per_hash: int,
    progress_interval: float,
    progress_rows: int,
) -> List[Dict[str, str]]:
    samples: List[Dict[str, str]] = []
    collected: Dict[str, int] = {h: 0 for h in target_hashes}
    csv.field_size_limit(min(2**31 - 1, 2**30))
    total_bytes = os.path.getsize(path)
    start = time.time()
    last_log = start
    rows = 0
    bytes_read = 0

    with path.open("rb") as fb:
        header_line = fb.readline()
        bytes_read += len(header_line)
        if not header_line:
            return samples
        header = next(csv.reader([header_line.decode("utf-8", errors="ignore")]))
        col = {name: idx for idx, name in enumerate(header)}
        idx_addr = col.get("address")
        idx_z = col.get("z_total")
        idx_bc = col.get("bytecode")
        idx_erc20 = col.get("is_erc20")
        idx_erc721 = col.get("is_erc721")
        if idx_addr is None or idx_z is None or idx_bc is None:
            return samples

        while True:
            line = fb.readline()
            if not line:
                break
            bytes_read += len(line)
            rows += 1
            if progress_rows and rows % progress_rows == 0:
                last_log = maybe_log_progress(
                    f"{chain}:collect_samples",
                    bytes_read,
                    total_bytes,
                    start,
                    last_log,
                    progress_interval,
                )

            row = next(csv.reader([line.decode("utf-8", errors="ignore")]))
            if len(row) <= max(idx_addr, idx_z, idx_bc):
                continue
            try:
                z_val = float(row[idx_z])
            except ValueError:
                continue
            if z_val < tail_z:
                continue
            bc = (row[idx_bc] or "").lower()
            if not bc:
                continue
            h = hash_bytecode(bc)
            if h not in target_hashes:
                continue
            if collected[h] >= max_per_hash:
                continue
            collected[h] += 1
            samples.append({
                "bytecode_hash": h,
                "chain": chain,
                "address": (row[idx_addr] or "").lower(),
                "z_total": str(z_val),
                "is_erc20": to_bool(row[idx_erc20] if idx_erc20 is not None and idx_erc20 < len(row) else ""),
                "is_erc721": to_bool(row[idx_erc721] if idx_erc721 is not None and idx_erc721 < len(row) else ""),
                "bytecode_len_bytes": str(bytecode_len_bytes(bc)),
                "minimal_proxy": "true" if is_minimal_proxy(bc) else "false",
            })
            if all(collected[h] >= max_per_hash for h in target_hashes):
                break

    maybe_log_progress(f"{chain}:collect_samples", bytes_read, total_bytes, start, last_log, 0)
    return samples


def load_counts_cache(cache_csv: Path, cache_meta: Path, tail_z: float, src_path: Path) -> Dict[str, int] | None:
    if not cache_csv.exists() or not cache_meta.exists():
        return None
    try:
        meta = json.loads(cache_meta.read_text(encoding="ascii"))
    except (OSError, json.JSONDecodeError):
        return None
    if meta.get("tail_z") != tail_z:
        return None
    if meta.get("file_size") != os.path.getsize(src_path):
        return None
    counts: Dict[str, int] = {}
    with cache_csv.open(newline="", encoding="ascii") as f:
        reader = csv.DictReader(f)
        for row in reader:
            h = row.get("bytecode_hash", "")
            try:
                c = int(row.get("count", "0"))
            except ValueError:
                continue
            if h:
                counts[h] = c
    return counts


def save_counts_cache(cache_csv: Path, cache_meta: Path, counts: Dict[str, int], tail_z: float, src_path: Path) -> None:
    cache_csv.parent.mkdir(parents=True, exist_ok=True)
    with cache_csv.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=["bytecode_hash", "count"])
        writer.writeheader()
        for h, c in counts.items():
            writer.writerow({"bytecode_hash": h, "count": c})
    meta = {
        "tail_z": tail_z,
        "file_size": os.path.getsize(src_path),
        "file_mtime": os.path.getmtime(src_path),
        "hashes": len(counts),
    }
    cache_meta.write_text(json.dumps(meta, ensure_ascii=True, indent=2), encoding="ascii")


def hash_list_signature(hashes: List[str]) -> str:
    joined = ",".join(hashes).encode("ascii")
    return hashlib.blake2b(joined, digest_size=8).hexdigest()


def load_samples_cache(cache_csv: Path, cache_meta: Path, tail_z: float, top_sig: str, max_per_hash: int) -> List[Dict[str, str]] | None:
    if not cache_csv.exists() or not cache_meta.exists():
        return None
    try:
        meta = json.loads(cache_meta.read_text(encoding="ascii"))
    except (OSError, json.JSONDecodeError):
        return None
    if meta.get("tail_z") != tail_z or meta.get("top_sig") != top_sig or meta.get("max_per_hash") != max_per_hash:
        return None
    rows: List[Dict[str, str]] = []
    with cache_csv.open(newline="", encoding="ascii") as f:
        reader = csv.DictReader(f)
        rows.extend(reader)
    return rows


def save_samples_cache(cache_csv: Path, cache_meta: Path, rows: List[Dict[str, str]], tail_z: float, top_sig: str, max_per_hash: int) -> None:
    cache_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "bytecode_hash",
        "chain",
        "address",
        "z_total",
        "is_erc20",
        "is_erc721",
        "bytecode_len_bytes",
        "minimal_proxy",
    ]
    with cache_csv.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
    meta = {
        "tail_z": tail_z,
        "top_sig": top_sig,
        "max_per_hash": max_per_hash,
        "rows": len(rows),
    }
    cache_meta.write_text(json.dumps(meta, ensure_ascii=True, indent=2), encoding="ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract tail reuse cases.")
    parser.add_argument("--tail-z", type=float, default=10.0)
    parser.add_argument("--top-n", type=int, default=10)
    parser.add_argument("--max-per-hash", type=int, default=3)
    parser.add_argument("--progress-interval", type=float, default=5.0)
    parser.add_argument("--progress-rows", type=int, default=50000)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--cache-dir", default="Agent/data/tail_reuse_cache")
    parser.add_argument("--out-summary", default="Agent/data/cross_chain_tail_reuse_case_summary.csv")
    parser.add_argument("--out-cases", default="Agent/data/cross_chain_tail_reuse_cases.csv")
    parser.add_argument("--out-md", default="Agent/data/cross_chain_tail_reuse_cases.md")
    args = parser.parse_args()

    cache_dir = Path(args.cache_dir)

    counts_by_chain: Dict[str, Dict[str, int]] = {}
    for chain, path_str in DATASETS.items():
        src_path = Path(path_str)
        cache_csv = cache_dir / f"tail_hash_counts_{chain.lower()}.csv"
        cache_meta = cache_dir / f"tail_hash_counts_{chain.lower()}.meta.json"
        counts = load_counts_cache(cache_csv, cache_meta, args.tail_z, src_path) if args.resume else None
        if counts is None:
            counts = count_tail_hashes(
                src_path,
                args.tail_z,
                f"{chain}:count_tail_hashes",
                args.progress_interval,
                args.progress_rows,
            )
            save_counts_cache(cache_csv, cache_meta, counts, args.tail_z, src_path)
        counts_by_chain[chain] = counts

    top_hashes = select_top_hashes(counts_by_chain, args.top_n)
    top_set = set(top_hashes)
    top_sig = hash_list_signature(top_hashes)

    summary_rows: List[Dict[str, str]] = []
    for h in top_hashes:
        row = {
            "bytecode_hash": h,
            "tail_z_threshold": str(args.tail_z),
            "count_bsc": str(counts_by_chain["BSC"].get(h, 0)),
            "count_polygon": str(counts_by_chain["Polygon"].get(h, 0)),
            "count_avalanche": str(counts_by_chain["Avalanche"].get(h, 0)),
        }
        counts = [int(row["count_bsc"]), int(row["count_polygon"]), int(row["count_avalanche"])]
        present = [name for name, c in zip(["BSC", "Polygon", "Avalanche"], counts) if c > 0]
        row["chains_present"] = ",".join(present)
        row["total_count"] = str(sum(counts))
        summary_rows.append(row)

    samples: List[Dict[str, str]] = []
    for chain, path_str in DATASETS.items():
        cache_csv = cache_dir / f"tail_reuse_samples_{chain.lower()}.csv"
        cache_meta = cache_dir / f"tail_reuse_samples_{chain.lower()}.meta.json"
        cached = load_samples_cache(cache_csv, cache_meta, args.tail_z, top_sig, args.max_per_hash) if args.resume else None
        if cached is not None:
            samples.extend(cached)
            continue
        chain_samples = collect_samples(
            Path(path_str),
            chain,
            top_set,
            args.tail_z,
            args.max_per_hash,
            args.progress_interval,
            args.progress_rows,
        )
        save_samples_cache(cache_csv, cache_meta, chain_samples, args.tail_z, top_sig, args.max_per_hash)
        samples.extend(chain_samples)

    summary_path = Path(args.out_summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_path.open("w", newline="", encoding="ascii") as f:
        fieldnames = [
            "bytecode_hash",
            "tail_z_threshold",
            "chains_present",
            "count_bsc",
            "count_polygon",
            "count_avalanche",
            "total_count",
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in summary_rows:
            writer.writerow(row)

    cases_path = Path(args.out_cases)
    cases_path.parent.mkdir(parents=True, exist_ok=True)
    case_fields = [
        "bytecode_hash",
        "chain",
        "address",
        "z_total",
        "is_erc20",
        "is_erc721",
        "bytecode_len_bytes",
        "minimal_proxy",
    ]
    with cases_path.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=case_fields)
        writer.writeheader()
        for row in samples:
            writer.writerow({k: row.get(k, "") for k in case_fields})

    md_path = Path(args.out_md)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    with md_path.open("w", encoding="ascii") as f:
        f.write("| bytecode_hash | chain | address | z_total | is_erc20 | is_erc721 | bytecode_len_bytes | minimal_proxy |\n")
        f.write("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
        for row in samples:
            f.write("| {bytecode_hash} | {chain} | {address} | {z_total} | {is_erc20} | {is_erc721} | {bytecode_len_bytes} | {minimal_proxy} |\n".format(**row))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
