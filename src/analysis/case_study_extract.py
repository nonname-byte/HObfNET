#!/usr/bin/env python3
import csv
import hashlib
import math
from pathlib import Path
from typing import Dict, List, Optional, Tuple


TOP_N_OVERALL = 10
TOP_N_ERC20 = 5
TOP_N_ERC721 = 5
HASH_BYTES = 8

ERC20_SELECTORS = {
    "0xa9059cbb",  # transfer
    "0x095ea7b3",  # approve
    "0x23b872dd",  # transferFrom
    "0x70a08231",  # balanceOf
    "0x18160ddd",  # totalSupply
    "0xdd62ed3e",  # allowance
}

ERC721_SELECTORS = {
    "0x42842e0e",  # safeTransferFrom
    "0x23b872dd",  # transferFrom
    "0x6352211e",  # ownerOf
    "0x70a08231",  # balanceOf
    "0x095ea7b3",  # approve
    "0xa22cb465",  # setApprovalForAll
    "0xe985e9c5",  # isApprovedForAll
    "0xb88d4fde",  # safeTransferFrom (bytes)
}

PROXY_PREFIX = "363d3d373d3d3d363d73"
PROXY_SUFFIX = "5af43d82803e903d91602b57fd5bf3"


def parse_float(value: str) -> Optional[float]:
    value = value.strip()
    if value == "":
        return None
    try:
        return float(value)
    except ValueError:
        return None


def hash_bytecode(bytecode: str) -> str:
    h = hashlib.blake2b(bytecode.encode("ascii"), digest_size=HASH_BYTES).digest()
    return h.hex()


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
    if sig == "":
        return False
    parts = {s.strip() for s in sig.split(",") if s.strip()}
    return any(sel in parts for sel in selectors)


def is_minimal_proxy(bytecode: str) -> bool:
    if bytecode.startswith("0x"):
        bytecode = bytecode[2:]
    b = bytecode.lower()
    return (PROXY_PREFIX in b) and (PROXY_SUFFIX in b)


def push_top(heap: List[Tuple[float, Dict]], record: Dict, max_n: int) -> None:
    z = record["z_total"]
    if z is None:
        return
    if len(heap) < max_n:
        heap.append((z, record))
        heap.sort(key=lambda x: x[0])
        return
    if z > heap[0][0]:
        heap[0] = (z, record)
        heap.sort(key=lambda x: x[0])


def scan_dataset(name: str, label: str, path: Path) -> List[Dict]:
    csv.field_size_limit(min(2**31 - 1, 2**30))
    top_overall: List[Tuple[float, Dict]] = []
    top_erc20: List[Tuple[float, Dict]] = []
    top_erc721: List[Tuple[float, Dict]] = []

    with path.open(newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        col = {name: idx for idx, name in enumerate(header)}

        for row in reader:
            z_val = parse_float(row[col["z_total"]]) if "z_total" in col else None
            if z_val is None:
                continue

            bytecode = row[col["bytecode"]].strip().lower()
            sig = row[col["function_sighashes"]].strip()
            addr = row[col["address"]].strip()
            is_erc20 = row[col["is_erc20"]].strip().lower() == "true"
            is_erc721 = row[col["is_erc721"]].strip().lower() == "true"

            if len(top_overall) < TOP_N_OVERALL or z_val > top_overall[0][0] \
               or (is_erc20 and (len(top_erc20) < TOP_N_ERC20 or z_val > top_erc20[0][0])) \
               or (is_erc721 and (len(top_erc721) < TOP_N_ERC721 or z_val > top_erc721[0][0])):
                record = {
                    "dataset": name,
                    "label": label,
                    "address": addr,
                    "z_total": z_val,
                    "is_erc20": is_erc20,
                    "is_erc721": is_erc721,
                    "sig_count": sighash_count(sig),
                    "has_erc20_selectors": has_selectors(sig, ERC20_SELECTORS),
                    "has_erc721_selectors": has_selectors(sig, ERC721_SELECTORS),
                    "bytecode_len_bytes": bytecode_len_bytes(bytecode),
                    "bytecode_hash": hash_bytecode(bytecode) if bytecode else "",
                    "minimal_proxy": is_minimal_proxy(bytecode) if bytecode else False,
                }

                push_top(top_overall, record, TOP_N_OVERALL)
                if is_erc20:
                    push_top(top_erc20, record, TOP_N_ERC20)
                if is_erc721:
                    push_top(top_erc721, record, TOP_N_ERC721)

    rows = []
    for cat, heap in [
        ("top_overall", top_overall),
        ("top_erc20", top_erc20),
        ("top_erc721", top_erc721),
    ]:
        heap_sorted = sorted(heap, key=lambda x: x[0], reverse=True)
        for rank, (_, record) in enumerate(heap_sorted, start=1):
            row = dict(record)
            row["category"] = cat
            row["rank"] = rank
            rows.append(row)
    return rows


def main() -> None:
    datasets = [
        ("avalanche", "avalanche", Path("deduplicated_avalanche_pred.csv")),
        ("polygon", "polygon", Path("deduplicated_polygon_pred.csv")),
        ("results", "bsc", Path("deduplicated_results_pred.csv")),
    ]

    rows = []
    for name, label, path in datasets:
        rows.extend(scan_dataset(name, label, path))

    out_path = Path("Agent/data/case_studies.csv")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fields = sorted({k for row in rows for k in row.keys()})
    with out_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    notes_path = Path("Agent/data/case_study_notes.md")
    with notes_path.open("w", encoding="ascii") as f:
        f.write("# Case Study Selection Notes\n\n")
        f.write(f"- Top overall: {TOP_N_OVERALL} per dataset\n")
        f.write(f"- Top ERC20: {TOP_N_ERC20} per dataset (is_erc20=True)\n")
        f.write(f"- Top ERC721: {TOP_N_ERC721} per dataset (is_erc721=True)\n")
        f.write("- Bytecode hash: blake2b-64 (hex)\n")
        f.write("- Minimal proxy heuristic: EIP-1167 prefix+suffix match\n")
        f.write("- Dataset labels: avalanche, polygon, bsc (results file)\n")


if __name__ == "__main__":
    main()
