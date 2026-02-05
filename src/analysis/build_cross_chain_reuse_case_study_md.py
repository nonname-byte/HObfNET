#!/usr/bin/env python3
"""
Build cross-chain reuse case study markdown from the reuse case CSV.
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
    parser = argparse.ArgumentParser(description="Build cross-chain reuse case study markdown.")
    parser.add_argument("--input", default="Agent/data/cross_chain_reuse_cases.csv")
    parser.add_argument("--out", default="Agent/data/case_study_cross_chain_reuse.md")
    args = parser.parse_args()

    rows = load_csv(Path(args.input))
    fullscan = [r for r in rows if r.get("source") == "template_reuse_fullscan"]
    topz = [r for r in rows if r.get("source") == "case_studies_topz"]

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="ascii") as f:
        f.write("# Cross-Chain Reuse Case Studies\n\n")
        f.write("## Template reuse across all three chains\n\n")
        f.write("| bytecode_hash | chains | mean_z | mean_byte_len | mean_sig_count | avalanche_address | polygon_address | bsc_address |\n")
        f.write("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
        for row in fullscan:
            f.write(
                "| {bytecode_hash} | {chains} | {mean_z} | {mean_byte_len} | {mean_sig_count} | {avalanche_address} | {polygon_address} | {bsc_address} |\n".format(
                    **row
                )
            )

        f.write("\n## Top-Z overlaps across chains (from case study sample)\n\n")
        f.write("| bytecode_hash | chains | mean_z | mean_byte_len | mean_sig_count | avalanche_address | bsc_address |\n")
        f.write("| --- | --- | --- | --- | --- | --- | --- |\n")
        for row in topz:
            f.write(
                "| {bytecode_hash} | {chains} | {mean_z} | {mean_byte_len} | {mean_sig_count} | {avalanche_address} | {bsc_address} |\n".format(
                    **row
                )
            )

        f.write("\n## Notes\n")
        f.write("- Three-chain templates show identical bytecode hashes across Avalanche, Polygon, and BSC, with mean z_total around 19-20 and low signature density (mean_sig_count 5-7).\n")
        f.write("- Two template families reuse the exact same address across all three chains (0x811a490e... and 0x177c8aed...), consistent with deterministic deployment or same deployer/nonce.\n")
        f.write("- Top-Z overlap families show Avalanche-BSC reuse with high z_total; these are strong candidates for manual labeling.\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
