#!/usr/bin/env python3
import csv
import hashlib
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

HASH_BYTES = 8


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


def byte_stats(bytecode: str) -> Dict[str, Optional[float]]:
    if bytecode.startswith("0x"):
        bytecode = bytecode[2:]
    if len(bytecode) < 2:
        return {"unique_byte_ratio": None, "zero_byte_ratio": None}
    data = bytes.fromhex(bytecode)
    if not data:
        return {"unique_byte_ratio": None, "zero_byte_ratio": None}
    unique_ratio = len(set(data)) / 256.0
    zero_ratio = data.count(0) / len(data)
    return {"unique_byte_ratio": unique_ratio, "zero_byte_ratio": zero_ratio}


def sighash_count(sig: str) -> int:
    sig = sig.strip()
    if sig == "":
        return 0
    return 1 + sig.count(",")


def selector_counts(sig: str) -> Dict[str, int]:
    sig = sig.strip()
    if sig == "":
        return {"erc20_count": 0, "erc721_count": 0}
    parts = {s.strip() for s in sig.split(",") if s.strip()}
    erc20_count = len([s for s in ERC20_SELECTORS if s in parts])
    erc721_count = len([s for s in ERC721_SELECTORS if s in parts])
    return {"erc20_count": erc20_count, "erc721_count": erc721_count}


def load_selection() -> List[Dict]:
    cases = list(csv.DictReader(open("Agent/data/case_studies.csv", newline="")))
    selected = []
    # Top 3 overall per dataset
    for dataset in {"avalanche", "polygon", "results"}:
        top = [r for r in cases if r["dataset"] == dataset and r["category"] == "top_overall"]
        top.sort(key=lambda r: float(r["z_total"]), reverse=True)
        selected.extend(top[:3])

    # Add one extra high-Z token example not already selected
    remaining = [r for r in cases if r["category"] in {"top_erc20", "top_erc721"}]
    remaining.sort(key=lambda r: float(r["z_total"]), reverse=True)
    chosen_addr = {r["address"] for r in selected}
    for r in remaining:
        if r["address"] not in chosen_addr:
            selected.append(r)
            break
    return selected


def scan_dataset(name: str, path: Path, targets: Dict[str, Dict]) -> None:
    csv.field_size_limit(min(2**31 - 1, 2**30))
    remaining = {addr for addr, meta in targets.items() if meta["dataset"] == name}
    if not remaining:
        return

    with path.open(newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        col = {name: idx for idx, name in enumerate(header)}
        for row in reader:
            addr = row[col["address"]].strip()
            if addr not in remaining:
                continue
            bytecode = row[col["bytecode"]].strip().lower()
            sig = row[col["function_sighashes"]].strip()
            z_val = parse_float(row[col["z_total"]])
            is_erc20 = row[col["is_erc20"]].strip().lower() == "true"
            is_erc721 = row[col["is_erc721"]].strip().lower() == "true"
            byte_len = bytecode_len_bytes(bytecode)
            sig_count = sighash_count(sig)
            sel = selector_counts(sig)
            stats = byte_stats(bytecode)
            sig_density = None
            if byte_len and byte_len > 0:
                sig_density = sig_count / (byte_len / 1024.0)

            targets[addr].update({
                "z_total": z_val,
                "bytecode_len_bytes": byte_len,
                "sig_count": sig_count,
                "sig_density_per_kb": sig_density,
                "erc20_selector_count": sel["erc20_count"],
                "erc721_selector_count": sel["erc721_count"],
                "erc20_selector_coverage": sel["erc20_count"] / len(ERC20_SELECTORS),
                "erc721_selector_coverage": sel["erc721_count"] / len(ERC721_SELECTORS),
                "has_erc20_selectors": sel["erc20_count"] > 0,
                "has_erc721_selectors": sel["erc721_count"] > 0,
                "is_erc20": is_erc20,
                "is_erc721": is_erc721,
                "bytecode_hash": hash_bytecode(bytecode) if bytecode else "",
                "unique_byte_ratio": stats["unique_byte_ratio"],
                "zero_byte_ratio": stats["zero_byte_ratio"],
            })
            remaining.remove(addr)
            if not remaining:
                break


def main() -> None:
    selection = load_selection()
    targets: Dict[str, Dict] = {}
    for row in selection:
        targets[row["address"]] = {
            "dataset": row["dataset"],
            "label": row["label"],
            "category": row["category"],
            "rank": int(row["rank"]),
        }

    datasets = [
        ("avalanche", Path("deduplicated_avalanche_pred.csv")),
        ("polygon", Path("deduplicated_polygon_pred.csv")),
        ("results", Path("deduplicated_results_pred.csv")),
    ]
    for name, path in datasets:
        scan_dataset(name, path, targets)

    out_dir = Path("Agent/data")
    out_dir.mkdir(parents=True, exist_ok=True)

    rows = []
    for addr, data in targets.items():
        row = {"address": addr}
        row.update(data)
        rows.append(row)

    fields = sorted({k for row in rows for k in row.keys()})
    with (out_dir / "topz_selected.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    with (out_dir / "topz_structure_profiles.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    with (out_dir / "topz_profile_notes.md").open("w", encoding="ascii") as f:
        f.write("# Top-Z Structure Profiles\n\n")
        f.write("- Selection: top-3 overall per dataset + 1 extra token example\n")
        f.write("- ERC20 selector coverage: 6 signatures\n")
        f.write("- ERC721 selector coverage: 8 signatures\n")
        f.write("- Sig density: signatures per KB of bytecode\n")


if __name__ == "__main__":
    main()
