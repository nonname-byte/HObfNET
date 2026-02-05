#!/usr/bin/env python3
import csv
import hashlib
from pathlib import Path
from typing import Dict, List, Optional


HASH_BYTES = 8
SAMPLE_ADDRS = 3
TOP_N = 10

ERC20_SELECTORS = {
    "0xa9059cbb",
    "0x095ea7b3",
    "0x23b872dd",
    "0x70a08231",
    "0x18160ddd",
    "0xdd62ed3e",
}

ERC721_SELECTORS = {
    "0x42842e0e",
    "0x23b872dd",
    "0x6352211e",
    "0x70a08231",
    "0x095ea7b3",
    "0xa22cb465",
    "0xe985e9c5",
    "0xb88d4fde",
}


def hash_bytecode(bytecode: str) -> str:
    h = hashlib.blake2b(bytecode.encode("ascii"), digest_size=HASH_BYTES).digest()
    return h.hex()


def parse_float(value: str) -> Optional[float]:
    value = value.strip()
    if value == "":
        return None
    try:
        return float(value)
    except ValueError:
        return None


def bytecode_len_bytes(bytecode: str) -> Optional[int]:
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


def has_selectors(sig: str, selectors: set) -> bool:
    sig = sig.strip()
    if sig == "":
        return False
    parts = {s.strip() for s in sig.split(",") if s.strip()}
    return any(sel in parts for sel in selectors)


def load_candidates(path: Path) -> Dict[str, Dict]:
    candidates = {}
    with path.open(newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            h = row["hash_hex"].strip()
            chains = row["chains"].strip()
            chain_count = len([c for c in chains.split(",") if c])
            candidates[h] = {
                "chains": chains,
                "chain_count": chain_count,
            }
    return candidates


def init_stats() -> Dict:
    return {
        "count": 0,
        "sum_z": 0.0,
        "min_z": None,
        "max_z": None,
        "sum_sig": 0,
        "sum_byte_len": 0,
        "erc20_true": 0,
        "erc721_true": 0,
        "erc20_sel": 0,
        "erc721_sel": 0,
        "samples": [],
    }


def update_stats(stats: Dict, addr: str, z_val: Optional[float], sig: str,
                 byte_len: Optional[int], is_erc20: bool, is_erc721: bool) -> None:
    stats["count"] += 1
    if z_val is not None:
        stats["sum_z"] += z_val
        stats["min_z"] = z_val if stats["min_z"] is None else min(stats["min_z"], z_val)
        stats["max_z"] = z_val if stats["max_z"] is None else max(stats["max_z"], z_val)
    stats["sum_sig"] += sighash_count(sig)
    if byte_len is not None:
        stats["sum_byte_len"] += byte_len
    if is_erc20:
        stats["erc20_true"] += 1
    if is_erc721:
        stats["erc721_true"] += 1
    if has_selectors(sig, ERC20_SELECTORS):
        stats["erc20_sel"] += 1
    if has_selectors(sig, ERC721_SELECTORS):
        stats["erc721_sel"] += 1
    if len(stats["samples"]) < SAMPLE_ADDRS:
        stats["samples"].append(addr)


def scan_dataset(name: str, path: Path, candidates: Dict[str, Dict]) -> None:
    csv.field_size_limit(min(2**31 - 1, 2**30))
    with path.open(newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        col = {name: idx for idx, name in enumerate(header)}

        for row in reader:
            bytecode = row[col["bytecode"]].strip().lower()
            if len(bytecode) <= 2:
                continue
            h = hash_bytecode(bytecode)
            if h not in candidates:
                continue
            entry = candidates[h].setdefault("datasets", {}).setdefault(name, init_stats())

            addr = row[col["address"]].strip()
            z_val = parse_float(row[col["z_total"]])
            sig = row[col["function_sighashes"]].strip()
            byte_len = bytecode_len_bytes(bytecode)
            is_erc20 = row[col["is_erc20"]].strip().lower() == "true"
            is_erc721 = row[col["is_erc721"]].strip().lower() == "true"
            update_stats(entry, addr, z_val, sig, byte_len, is_erc20, is_erc721)


def finalize_stats(candidates: Dict[str, Dict]) -> Dict[str, Dict]:
    for h, entry in candidates.items():
        total = 0
        for ds_stats in entry.get("datasets", {}).values():
            total += ds_stats["count"]
        entry["total_count"] = total
    return candidates


def main() -> None:
    candidates = load_candidates(Path("Agent/data/bytecode_reuse_examples.csv"))
    datasets = [
        ("avalanche", Path("deduplicated_avalanche_pred.csv")),
        ("polygon", Path("deduplicated_polygon_pred.csv")),
        ("results", Path("deduplicated_results_pred.csv")),
    ]
    for name, path in datasets:
        scan_dataset(name, path, candidates)

    finalize_stats(candidates)

    # Aggregate per-hash summary for ranking
    agg_rows = []
    for h, entry in candidates.items():
        datasets_stats = entry.get("datasets", {})
        if not datasets_stats:
            continue
        mean_z_vals = []
        mean_byte_vals = []
        mean_sig_vals = []
        for ds_stats in datasets_stats.values():
            if ds_stats["count"] > 0:
                mean_z_vals.append(ds_stats["sum_z"] / ds_stats["count"])
                mean_byte_vals.append(ds_stats["sum_byte_len"] / ds_stats["count"])
                mean_sig_vals.append(ds_stats["sum_sig"] / ds_stats["count"])
        agg_rows.append({
            "hash_hex": h,
            "chains": entry.get("chains", ""),
            "chain_count": entry.get("chain_count", 0),
            "total_count": entry.get("total_count", 0),
            "mean_z": sum(mean_z_vals) / len(mean_z_vals) if mean_z_vals else None,
            "mean_byte_len": sum(mean_byte_vals) / len(mean_byte_vals) if mean_byte_vals else None,
            "mean_sig_count": sum(mean_sig_vals) / len(mean_sig_vals) if mean_sig_vals else None,
        })

    ranked_by_meanz = sorted(
        agg_rows,
        key=lambda x: (x["mean_z"] or 0, x["chain_count"]),
        reverse=True,
    )
    top_hashes = [row["hash_hex"] for row in ranked_by_meanz[:TOP_N]]

    # Write per-hash, per-dataset stats
    stats_rows = []
    sample_rows = []
    top_rows = ranked_by_meanz[:TOP_N]
    for h, entry in candidates.items():
        datasets_stats = entry.get("datasets", {})
        for ds_name, ds_stats in datasets_stats.items():
            count = ds_stats["count"]
            mean_z = ds_stats["sum_z"] / count if count > 0 and ds_stats["sum_z"] is not None else None
            mean_sig = ds_stats["sum_sig"] / count if count > 0 else None
            mean_byte = ds_stats["sum_byte_len"] / count if count > 0 else None
            stats_rows.append({
                "hash_hex": h,
                "chains": entry.get("chains", ""),
                "chain_count": entry.get("chain_count", 0),
                "dataset": ds_name,
                "count": count,
                "mean_z": mean_z,
                "min_z": ds_stats["min_z"],
                "max_z": ds_stats["max_z"],
                "mean_sig_count": mean_sig,
                "mean_byte_len": mean_byte,
                "erc20_share": ds_stats["erc20_true"] / count if count > 0 else None,
                "erc721_share": ds_stats["erc721_true"] / count if count > 0 else None,
                "erc20_selector_share": ds_stats["erc20_sel"] / count if count > 0 else None,
                "erc721_selector_share": ds_stats["erc721_sel"] / count if count > 0 else None,
            })
            for addr in ds_stats["samples"]:
                sample_rows.append({
                    "hash_hex": h,
                    "dataset": ds_name,
                    "address": addr,
                })

    for h in top_hashes:
        entry = candidates[h]
        top_rows.append({
            "hash_hex": h,
            "chains": entry.get("chains", ""),
            "chain_count": entry.get("chain_count", 0),
            "total_count": entry.get("total_count", 0),
        })

    out_dir = Path("Agent/data")
    out_dir.mkdir(parents=True, exist_ok=True)

    def write_csv(path: Path, rows: List[Dict]) -> None:
        if not rows:
            return
        fields = sorted({k for row in rows for k in row.keys()})
        with path.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)

    write_csv(out_dir / "reuse_cluster_stats.csv", stats_rows)
    write_csv(out_dir / "reuse_cluster_samples.csv", sample_rows)
    write_csv(out_dir / "reuse_cluster_top10_meanz.csv", top_rows)
    write_csv(out_dir / "reuse_cluster_summary.csv", agg_rows)


if __name__ == "__main__":
    main()
