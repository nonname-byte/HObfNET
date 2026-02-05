#!/usr/bin/env python3
"""
Build a consolidated cross-chain reuse case study table from existing datasets.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path
from typing import Dict, List


def load_csv(path: Path) -> List[Dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="ascii") as f:
        return list(csv.DictReader(f))


def main() -> int:
    parser = argparse.ArgumentParser(description="Build cross-chain reuse case studies.")
    parser.add_argument("--template", default="Agent/data/case_study_template_reuse.csv")
    parser.add_argument("--cases", default="Agent/data/case_studies.csv")
    parser.add_argument("--out", default="Agent/data/cross_chain_reuse_cases.csv")
    parser.add_argument("--out-md", default="Agent/data/cross_chain_reuse_cases.md")
    args = parser.parse_args()

    template_rows = load_csv(Path(args.template))
    case_rows = load_csv(Path(args.cases))

    combined: List[Dict[str, str]] = []

    for row in template_rows:
        combined.append({
            "bytecode_hash": row.get("hash_hex", ""),
            "chains": row.get("chains", ""),
            "chain_count": row.get("chain_count", ""),
            "total_count": row.get("total_count", ""),
            "mean_z": row.get("mean_z", ""),
            "mean_byte_len": row.get("mean_byte_len", ""),
            "mean_sig_count": row.get("mean_sig_count", ""),
            "avalanche_address": row.get("avalanche_address", ""),
            "polygon_address": row.get("polygon_address", ""),
            "bsc_address": row.get("bsc_address", ""),
            "source": "template_reuse_fullscan",
        })

    by_hash: Dict[str, List[Dict[str, str]]] = {}
    for row in case_rows:
        by_hash.setdefault(row.get("bytecode_hash", ""), []).append(row)

    for h, rows in by_hash.items():
        datasets = {r.get("dataset", "") for r in rows if r.get("dataset", "")}
        if len(datasets) < 2:
            continue

        mean_z = sum(float(r.get("z_total", "0") or 0) for r in rows) / len(rows)
        mean_len = sum(int(r.get("bytecode_len_bytes", "0") or 0) for r in rows) / len(rows)
        mean_sig = sum(int(r.get("sig_count", "0") or 0) for r in rows) / len(rows)

        addr_map = {r.get("dataset", ""): r.get("address", "") for r in rows}
        combined.append({
            "bytecode_hash": h,
            "chains": ",".join(sorted(datasets)),
            "chain_count": str(len(datasets)),
            "total_count": str(len(rows)),
            "mean_z": f"{mean_z:.6f}",
            "mean_byte_len": f"{mean_len:.1f}",
            "mean_sig_count": f"{mean_sig:.1f}",
            "avalanche_address": addr_map.get("avalanche", ""),
            "polygon_address": addr_map.get("polygon", ""),
            "bsc_address": addr_map.get("results", ""),
            "source": "case_studies_topz",
        })

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "bytecode_hash",
        "chains",
        "chain_count",
        "total_count",
        "mean_z",
        "mean_byte_len",
        "mean_sig_count",
        "avalanche_address",
        "polygon_address",
        "bsc_address",
        "source",
    ]
    with out_path.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in combined:
            writer.writerow({k: row.get(k, "") for k in fields})

    md_path = Path(args.out_md)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    with md_path.open("w", encoding="ascii") as f:
        f.write("| bytecode_hash | chains | chain_count | total_count | mean_z | mean_byte_len | mean_sig_count | avalanche_address | polygon_address | bsc_address | source |\n")
        f.write("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
        for row in combined:
            f.write("| {bytecode_hash} | {chains} | {chain_count} | {total_count} | {mean_z} | {mean_byte_len} | {mean_sig_count} | {avalanche_address} | {polygon_address} | {bsc_address} | {source} |\n".format(**row))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
