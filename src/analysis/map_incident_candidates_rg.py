#!/usr/bin/env python3
"""
Map incident tx-derived address candidates to dataset rows using rg.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional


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

PROXY_PREFIX = "363d3d373d3d3d363d73"
PROXY_SUFFIX = "5af43d82803e903d91602b57fd5bf3"


def parse_float(value: str) -> Optional[float]:
    value = (value or "").strip()
    if not value:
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


def hash_bytecode(bytecode: str) -> str:
    if not bytecode:
        return ""
    h = hashlib.blake2b(bytecode.encode("ascii"), digest_size=8).digest()
    return h.hex()


def sighash_count(sig: str) -> int:
    sig = (sig or "").strip()
    if sig == "":
        return 0
    return 1 + sig.count(",")


def has_selectors(sig: str, selectors: set) -> bool:
    sig = (sig or "").strip()
    if sig == "":
        return False
    parts = {s.strip() for s in sig.split(",") if s.strip()}
    return any(sel in parts for sel in selectors)


def is_minimal_proxy(bytecode: str) -> bool:
    if not bytecode:
        return False
    if bytecode.startswith("0x"):
        bytecode = bytecode[2:]
    b = bytecode.lower()
    return (PROXY_PREFIX in b) and (PROXY_SUFFIX in b)


def rg_collect_lines(dataset_path: Path, addresses: set[str], rg_bin: str, out_path: Optional[Path]) -> List[str]:
    if not addresses:
        return []
    with tempfile.NamedTemporaryFile(mode="w", delete=False) as tmp:
        for addr in sorted(addresses):
            tmp.write(addr + "\n")
        tmp_path = tmp.name

    cmd = [
        rg_bin,
        "--text",
        "--no-line-number",
        "--no-filename",
        "-F",
        "-i",
        "-f",
        tmp_path,
        str(dataset_path),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    os.unlink(tmp_path)
    if result.returncode not in (0, 1):
        raise RuntimeError(f"rg failed: {result.stderr.strip()}")
    lines = [line for line in result.stdout.splitlines() if line.strip()]

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="ascii") as f:
            for line in lines:
                f.write(line + "\n")

    return lines


def parse_dataset_lines(lines: List[str], header: List[str], addresses: set[str]) -> Dict[str, Dict]:
    csv.field_size_limit(min(2**31 - 1, 2**30))
    col = {name: idx for idx, name in enumerate(header)}
    found: Dict[str, Dict] = {}

    for line in lines:
        row = next(csv.reader([line]))
        if not row:
            continue
        if "address" not in col or col["address"] >= len(row):
            continue
        addr = row[col["address"]].strip().lower()
        if addr not in addresses:
            continue

        bytecode = row[col["bytecode"]].strip().lower() if "bytecode" in col and col["bytecode"] < len(row) else ""
        sigs = row[col["function_sighashes"]].strip() if "function_sighashes" in col and col["function_sighashes"] < len(row) else ""
        z_total = parse_float(row[col["z_total"]]) if "z_total" in col and col["z_total"] < len(row) else None

        found[addr] = {
            "z_total": z_total,
            "sig_count": sighash_count(sigs),
            "has_erc20_selectors": has_selectors(sigs, ERC20_SELECTORS),
            "has_erc721_selectors": has_selectors(sigs, ERC721_SELECTORS),
            "bytecode_len_bytes": bytecode_len_bytes(bytecode),
            "bytecode_hash": hash_bytecode(bytecode),
            "minimal_proxy": is_minimal_proxy(bytecode),
            "is_erc20": row[col["is_erc20"]].strip().lower() if "is_erc20" in col and col["is_erc20"] < len(row) else "",
            "is_erc721": row[col["is_erc721"]].strip().lower() if "is_erc721" in col and col["is_erc721"] < len(row) else "",
        }
        addresses.remove(addr)
        if not addresses:
            break

    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="Map incident tx-derived address candidates using rg.")
    parser.add_argument("--candidates", default="Agent/data/security_incidents_tx_candidates.csv")
    parser.add_argument("--mapped-out", default="Agent/data/security_incidents_tx_candidates_mapped.csv")
    parser.add_argument("--summary-out", default="Agent/data/security_incidents_tx_candidates_summary.md")
    parser.add_argument("--rg-bin", default="rg")
    parser.add_argument("--rg-out-dir", default="Agent/data")
    parser.add_argument("--chains", default="BSC,Polygon,Avalanche")
    args = parser.parse_args()

    candidates_path = Path(args.candidates)
    with candidates_path.open(newline="", encoding="ascii") as f:
        candidate_rows = list(csv.DictReader(f))

    chain_map = {
        "BSC": ("deduplicated_results_pred.csv", "bsc"),
        "Polygon": ("deduplicated_polygon_pred.csv", "polygon"),
        "Avalanche": ("deduplicated_avalanche_pred.csv", "avalanche"),
    }
    chains_filter = {c.strip() for c in args.chains.split(",") if c.strip()}
    chain_map = {k: v for k, v in chain_map.items() if k in chains_filter}

    chain_addresses: Dict[str, set[str]] = {}
    filtered_rows = [row for row in candidate_rows if row.get("chain") in chain_map and row.get("address")]
    for row in filtered_rows:
        chain = row.get("chain")
        addr = row.get("address", "").strip().lower()
        if not addr:
            continue
        chain_addresses.setdefault(chain, set()).add(addr)

    found_by_chain: Dict[str, Dict[str, Dict]] = {}
    for chain, (path_str, label) in chain_map.items():
        addr_set = set(chain_addresses.get(chain, set()))
        if not addr_set:
            found_by_chain[chain] = {}
            continue

        dataset_path = Path(path_str)
        with dataset_path.open() as f:
            header_line = f.readline()
        header = next(csv.reader([header_line]))

        rg_out = Path(args.rg_out_dir) / f"security_incidents_rg_lines_candidates_{label}.txt"
        lines = rg_collect_lines(dataset_path, addr_set, args.rg_bin, rg_out)
        found_by_chain[chain] = parse_dataset_lines(lines, header, addr_set)

    mapped_rows = []
    for row in filtered_rows:
        chain = row.get("chain")
        addr = row.get("address", "").strip().lower()
        found = found_by_chain.get(chain, {}).get(addr)
        out = dict(row)
        if found:
            out.update(found)
            out["match_status"] = "found"
        else:
            out["match_status"] = "not_found"
        mapped_rows.append(out)

    with open(args.mapped_out, "w", newline="", encoding="ascii") as f:
        fieldnames = sorted({k for row in mapped_rows for k in row.keys()}) if mapped_rows else []
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if fieldnames:
            writer.writeheader()
            writer.writerows(mapped_rows)

    total_candidates = len(filtered_rows)
    unique_addresses = len({r.get("address", "").lower() for r in filtered_rows if r.get("address")})
    total_found = sum(1 for row in mapped_rows if row.get("match_status") == "found")
    incidents_with_match = len({(r.get("chain"), r.get("incident_name")) for r in mapped_rows if r.get("match_status") == "found"})

    with open(args.summary_out, "w", encoding="ascii") as f:
        f.write("# Incident Candidate Mapping Summary (rg)\n\n")
        f.write(f"- candidates_total: {total_candidates}\n")
        f.write(f"- unique_addresses: {unique_addresses}\n")
        f.write(f"- addresses_found_in_datasets: {total_found}\n")
        f.write(f"- incidents_with_match: {incidents_with_match}\n")
        for chain in sorted(chain_map.keys()):
            chain_total = sum(1 for r in filtered_rows if r.get("chain") == chain)
            chain_found = sum(1 for r in mapped_rows if r.get("chain") == chain and r.get("match_status") == "found")
            f.write(f"- {chain.lower()}_addresses_found: {chain_found}/{chain_total}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
