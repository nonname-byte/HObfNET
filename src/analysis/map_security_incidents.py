#!/usr/bin/env python3
"""
Map incident addresses to model outputs (z_total, bytecode stats) per chain dataset.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional


ADDR_RE = re.compile(r"(?<![a-fA-F0-9])0x[a-fA-F0-9]{40}(?![a-fA-F0-9])")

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


def extract_addresses(text: str) -> List[str]:
    return [m.lower() for m in ADDR_RE.findall(text or "")]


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


def scan_dataset(path: Path, addresses: set[str], max_rows: int = 0) -> Dict[str, Dict]:
    if not addresses:
        return {}
    csv.field_size_limit(min(2**31 - 1, 2**30))
    found: Dict[str, Dict] = {}

    with path.open() as f:
        header_line = f.readline()
        if not header_line:
            return found
        header = next(csv.reader([header_line]))
        col = {name: idx for idx, name in enumerate(header)}

        row_count = 0
        for line in f:
            row_count += 1
            if max_rows and row_count >= max_rows:
                break

            lower_line = line.lower()
            addr_hit = None
            for addr in addresses:
                if addr in lower_line:
                    addr_hit = addr
                    break
            if not addr_hit:
                continue

            row = next(csv.reader([line]))
            addr = row[col["address"]].strip().lower()
            if addr not in addresses:
                continue

            bytecode = row[col["bytecode"]].strip().lower() if "bytecode" in col else ""
            sigs = row[col["function_sighashes"]].strip() if "function_sighashes" in col else ""
            z_total = parse_float(row[col["z_total"]]) if "z_total" in col else None

            found[addr] = {
                "z_total": z_total,
                "sig_count": sighash_count(sigs),
                "has_erc20_selectors": has_selectors(sigs, ERC20_SELECTORS),
                "has_erc721_selectors": has_selectors(sigs, ERC721_SELECTORS),
                "bytecode_len_bytes": bytecode_len_bytes(bytecode),
                "bytecode_hash": hash_bytecode(bytecode),
                "minimal_proxy": is_minimal_proxy(bytecode),
                "is_erc20": row[col["is_erc20"]].strip().lower() if "is_erc20" in col else "",
                "is_erc721": row[col["is_erc721"]].strip().lower() if "is_erc721" in col else "",
            }
            addresses.remove(addr)
            if not addresses:
                break
    return found


def build_address_records(rows: Iterable[Dict[str, str]]) -> tuple[list[Dict], list[Dict]]:
    records: List[Dict] = []
    missing: List[Dict] = []
    role_priority = {"victim": 2, "attacker": 1, "explorer": 0}

    for row in rows:
        chain = row.get("chain", "").strip()
        address_meta: Dict[str, Dict] = {}

        for field, role in [
            ("victim_address", "victim"),
            ("victim_contract_address", "victim"),
            ("attacker_address", "attacker"),
            ("attacker_contract_address", "attacker"),
            ("explorer_links", "explorer"),
        ]:
            for addr in extract_addresses(row.get(field, "")):
                existing = address_meta.get(addr)
                if (existing is None) or (role_priority[role] > role_priority[existing["role"]]):
                    address_meta[addr] = {"role": role, "source_field": field}

        if not address_meta:
            missing.append(row)
            continue

        for addr, meta in address_meta.items():
            records.append({
                "chain": chain,
                "incident_name": row.get("incident_name", "").strip(),
                "date": row.get("date", "").strip(),
                "protocol": row.get("protocol", "").strip(),
                "exploit_type": row.get("exploit_type", "").strip(),
                "loss_amount_usd": row.get("loss_amount_usd", "").strip(),
                "confidence": row.get("confidence", "").strip(),
                "address": addr,
                "address_role": meta["role"],
                "address_source": meta["source_field"],
            })

    return records, missing


def main() -> int:
    parser = argparse.ArgumentParser(description="Map incident addresses to dataset rows.")
    parser.add_argument("--incidents", default="Agent/data/security_incidents_extracted.csv")
    parser.add_argument("--addresses-out", default="Agent/data/security_incidents_addresses_full.csv")
    parser.add_argument("--missing-out", default="Agent/data/security_incidents_missing.csv")
    parser.add_argument("--mapped-out", default="Agent/data/security_incidents_mapped.csv")
    parser.add_argument("--summary-out", default="Agent/data/security_incidents_mapping_summary.md")
    parser.add_argument("--max-rows", type=int, default=0)
    parser.add_argument("--chains", default="BSC,Polygon,Avalanche")
    args = parser.parse_args()

    incidents_path = Path(args.incidents)
    with incidents_path.open(newline="", encoding="ascii") as f:
        reader = csv.DictReader(f)
        incident_rows = list(reader)

    address_records, missing = build_address_records(incident_rows)

    Path(args.addresses_out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.addresses_out, "w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=sorted(address_records[0].keys()) if address_records else [])
        if address_records:
            writer.writeheader()
            writer.writerows(address_records)

    with open(args.missing_out, "w", newline="", encoding="ascii") as f:
        fieldnames = list(incident_rows[0].keys()) if incident_rows else []
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if fieldnames:
            writer.writeheader()
            writer.writerows(missing)

    chain_map = {
        "BSC": ("deduplicated_results_pred.csv", "bsc"),
        "Polygon": ("deduplicated_polygon_pred.csv", "polygon"),
        "Avalanche": ("deduplicated_avalanche_pred.csv", "avalanche"),
    }
    chains_filter = {c.strip() for c in args.chains.split(",") if c.strip()}
    chain_map = {k: v for k, v in chain_map.items() if k in chains_filter}

    chain_addresses: Dict[str, set[str]] = {}
    filtered_records = [rec for rec in address_records if rec["chain"] in chain_map]
    for rec in filtered_records:
        chain = rec["chain"]
        chain_addresses.setdefault(chain, set()).add(rec["address"])

    found_by_chain: Dict[str, Dict[str, Dict]] = {}
    for chain, (path_str, _) in chain_map.items():
        addr_set = set(chain_addresses.get(chain, set()))
        if not addr_set:
            found_by_chain[chain] = {}
            continue
        found_by_chain[chain] = scan_dataset(Path(path_str), addr_set, max_rows=args.max_rows)

    mapped_rows = []
    for rec in filtered_records:
        chain = rec["chain"]
        found = found_by_chain.get(chain, {}).get(rec["address"])
        row = dict(rec)
        if found:
            row.update(found)
            row["match_status"] = "found"
        else:
            row["match_status"] = "not_found"
        mapped_rows.append(row)

    with open(args.mapped_out, "w", newline="", encoding="ascii") as f:
        fieldnames = sorted({k for row in mapped_rows for k in row.keys()}) if mapped_rows else []
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if fieldnames:
            writer.writeheader()
            writer.writerows(mapped_rows)

    total_incidents = len(incident_rows)
    total_with_addr = len({(r["chain"], r["incident_name"]) for r in filtered_records})
    total_addresses = len(filtered_records)
    total_found = sum(1 for row in mapped_rows if row.get("match_status") == "found")

    with open(args.summary_out, "w", encoding="ascii") as f:
        f.write("# Incident Mapping Summary\n\n")
        f.write(f"- incidents_total: {total_incidents}\n")
        f.write(f"- incidents_with_full_address: {total_with_addr}\n")
        f.write(f"- addresses_extracted: {total_addresses}\n")
        f.write(f"- addresses_found_in_datasets: {total_found}\n")
        for chain in sorted(chain_map.keys()):
            chain_total = sum(1 for r in address_records if r["chain"] == chain)
            chain_found = sum(1 for r in mapped_rows if r["chain"] == chain and r.get("match_status") == "found")
            f.write(f"- {chain.lower()}_addresses_found: {chain_found}/{chain_total}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
