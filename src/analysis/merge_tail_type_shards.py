#!/usr/bin/env python3
import argparse
import csv
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple


OUT_DIR = Path("第四章参考资料/Agent/data")


def topk(counter: Counter, k: int) -> List[Tuple[str, int]]:
    return counter.most_common(k)


def merge_rows(path: Path, new_rows: List[Dict[str, object]], chain: str) -> None:
    if not new_rows and not path.exists():
        return
    rows: List[Dict[str, object]] = []
    if path.exists():
        with path.open(newline="") as f:
            reader = csv.DictReader(f)
            rows = [r for r in reader if r.get("chain") != chain]
    rows.extend(new_rows)
    if not rows:
        return
    fields = list(rows[0].keys())
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def load_counts(chain: str):
    selector_all = Counter()
    selector_tail = Counter()
    opcode_all = Counter()
    opcode_tail = Counter()
    total_selector_all = 0
    total_selector_tail = 0
    total_opcode_all = 0
    total_opcode_tail = 0
    sample_rate = None
    tail_cap = None

    for meta_path in OUT_DIR.glob(f"tail_counts_meta_{chain}_shard*.csv"):
        with meta_path.open(newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                total_selector_all += int(float(row["total_selector_all"]))
                total_selector_tail += int(float(row["total_selector_tail"]))
                total_opcode_all += int(float(row["total_opcode_all"]))
                total_opcode_tail += int(float(row["total_opcode_tail"]))
                sample_rate = row.get("sample_rate", sample_rate)
                tail_cap = row.get("tail_cap", tail_cap)

    for path in OUT_DIR.glob(f"tail_selector_counts_{chain}_shard*.csv"):
        with path.open(newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                selector_all[row["selector"]] += int(row["overall_count"])
                selector_tail[row["selector"]] += int(row["tail_count"])

    for path in OUT_DIR.glob(f"tail_opcode_counts_{chain}_shard*.csv"):
        with path.open(newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                opcode_all[row["opcode"]] += int(row["overall_count"])
                opcode_tail[row["opcode"]] += int(row["tail_count"])

    return {
        "selector_all": selector_all,
        "selector_tail": selector_tail,
        "opcode_all": opcode_all,
        "opcode_tail": opcode_tail,
        "total_selector_all": total_selector_all,
        "total_selector_tail": total_selector_tail,
        "total_opcode_all": total_opcode_all,
        "total_opcode_tail": total_opcode_tail,
        "sample_rate": sample_rate,
        "tail_cap": tail_cap,
    }


def build_selector_rows(chain: str, stats: Dict[str, object]) -> List[Dict[str, object]]:
    rows = []
    selector_all: Counter = stats["selector_all"]
    selector_tail: Counter = stats["selector_tail"]
    total_selector_all = stats["total_selector_all"]
    total_selector_tail = stats["total_selector_tail"]

    for scope, counter, total in (
        ("overall", selector_all, total_selector_all),
        ("tail", selector_tail, total_selector_tail),
    ):
        for selector, count in topk(counter, 20):
            share = count / total if total else 0.0
            rows.append({
                "chain": chain,
                "scope": scope,
                "selector": selector,
                "count": count,
                "share": round(share, 6),
                "rows_used": "merged",
            })
    return rows


def build_selector_enrichment(chain: str, stats: Dict[str, object]) -> List[Dict[str, object]]:
    rows = []
    selector_all: Counter = stats["selector_all"]
    selector_tail: Counter = stats["selector_tail"]
    total_selector_all = stats["total_selector_all"]
    total_selector_tail = stats["total_selector_tail"]
    for selector, count in selector_tail.most_common(50):
        if count < 20:
            continue
        tail_share = count / total_selector_tail if total_selector_tail else 0.0
        overall_share = selector_all[selector] / total_selector_all if total_selector_all else 0.0
        enrich = (tail_share / overall_share) if overall_share > 0 else None
        rows.append({
            "chain": chain,
            "selector": selector,
            "tail_count": count,
            "tail_share": round(tail_share, 6),
            "overall_share": round(overall_share, 6),
            "enrichment": round(enrich, 3) if enrich is not None else "NA",
            "rows_used": "merged",
        })
    return rows


def build_opcode_enrichment(chain: str, stats: Dict[str, object]) -> List[Dict[str, object]]:
    rows = []
    opcode_all: Counter = stats["opcode_all"]
    opcode_tail: Counter = stats["opcode_tail"]
    total_opcode_all = stats["total_opcode_all"]
    total_opcode_tail = stats["total_opcode_tail"]
    sample_rate = stats.get("sample_rate", "NA")
    tail_cap = stats.get("tail_cap", "NA")

    for op, count in opcode_tail.most_common(50):
        if count < 100:
            continue
        tail_share = count / total_opcode_tail if total_opcode_tail else 0.0
        overall_share = opcode_all[op] / total_opcode_all if total_opcode_all else 0.0
        enrich = (tail_share / overall_share) if overall_share > 0 else None
        rows.append({
            "chain": chain,
            "opcode": op,
            "tail_count": count,
            "tail_share": round(tail_share, 6),
            "overall_share": round(overall_share, 6),
            "enrichment": round(enrich, 3) if enrich is not None else "NA",
            "rows_used": "merged",
            "sample_rate": sample_rate,
            "tail_cap": tail_cap,
        })
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Merge tail_type_analysis shard outputs.")
    parser.add_argument("--chain", choices=["BSC", "Polygon", "Avalanche", "all"], default="all")
    args = parser.parse_args()

    chains = ["BSC", "Polygon", "Avalanche"] if args.chain == "all" else [args.chain]
    for chain in chains:
        stats = load_counts(chain)
        selector_rows = build_selector_rows(chain, stats)
        selector_enrich_rows = build_selector_enrichment(chain, stats)
        opcode_rows = build_opcode_enrichment(chain, stats)

        if selector_rows:
            merge_rows(OUT_DIR / "tail_selectors_topk.csv", selector_rows, chain)
        if selector_enrich_rows:
            merge_rows(OUT_DIR / "tail_selectors_enrichment.csv", selector_enrich_rows, chain)
        if opcode_rows:
            merge_rows(OUT_DIR / "tail_opcode_enrichment.csv", opcode_rows, chain)


if __name__ == "__main__":
    main()
