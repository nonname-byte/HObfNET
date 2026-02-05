#!/usr/bin/env python3
import argparse
import csv
import hashlib
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

try:
    from tqdm import tqdm
except Exception:  # pragma: no cover - fallback if tqdm is unavailable
    def tqdm(x, **kwargs):
        return x


DATA_DIR = Path("第四章参考资料/Reference")
OUT_DIR = Path("第四章参考资料/Agent/data")

CHAIN_FILES = {
    "BSC": DATA_DIR / "deduplicated_results_pred.csv",
    "Polygon": DATA_DIR / "deduplicated_polygon_pred.csv",
    "Avalanche": DATA_DIR / "deduplicated_avalanche_pred.csv",
}

MAIN_CUTOFF = {
    "BSC": 16.82,
    "Polygon": 18.72,
    "Avalanche": 19.18,
}

SAMPLE_RATE_DEFAULT = {
    "BSC": 0.05,       # sample 5% of overall rows for opcode baseline
    "Polygon": 0.30,   # sample 30% for opcode baseline
    "Avalanche": 1.00, # full for opcode baseline
}

MAX_ROWS_DEFAULT = {
    "BSC": 200_000,
    "Polygon": 150_000,
    "Avalanche": 100_000,
}


def in_sample(address: str, rate: float) -> bool:
    if rate >= 1.0:
        return True
    h = hashlib.md5(address.encode("utf-8")).digest()
    val = int.from_bytes(h[:4], "big") / 2**32
    return val < rate


def in_shard(address: str, shard_total: int, shard_id: int) -> bool:
    if shard_total <= 1:
        return True
    h = hashlib.md5(address.encode("utf-8")).digest()
    bucket = int.from_bytes(h[:4], "big") % shard_total
    return bucket == shard_id


def parse_sighashes(value: str) -> List[str]:
    if not value:
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


def normalize_bytecode(hexstr: str) -> str:
    if not hexstr:
        return ""
    return hexstr[2:] if hexstr.startswith("0x") else hexstr


def decode_opcodes(hexstr: str) -> Iterable[str]:
    data = bytes.fromhex(hexstr)
    i = 0
    while i < len(data):
        op = data[i]
        i += 1
        if 0x60 <= op <= 0x7f:
            yield f"PUSH{op - 0x5f}"
            i += op - 0x5f
            continue
        if 0x80 <= op <= 0x8f:
            yield f"DUP{op - 0x7f}"
            continue
        if 0x90 <= op <= 0x9f:
            yield f"SWAP{op - 0x8f}"
            continue
        if 0xa0 <= op <= 0xa4:
            yield f"LOG{op - 0x9f}"
            continue
        OPCODES = {
            0x00: "STOP",
            0x01: "ADD",
            0x02: "MUL",
            0x03: "SUB",
            0x04: "DIV",
            0x05: "SDIV",
            0x06: "MOD",
            0x07: "SMOD",
            0x08: "ADDMOD",
            0x09: "MULMOD",
            0x0a: "EXP",
            0x0b: "SIGNEXTEND",
            0x10: "LT",
            0x11: "GT",
            0x12: "SLT",
            0x13: "SGT",
            0x14: "EQ",
            0x15: "ISZERO",
            0x16: "AND",
            0x17: "OR",
            0x18: "XOR",
            0x19: "NOT",
            0x1a: "BYTE",
            0x1b: "SHL",
            0x1c: "SHR",
            0x1d: "SAR",
            0x20: "SHA3",
            0x30: "ADDRESS",
            0x31: "BALANCE",
            0x32: "ORIGIN",
            0x33: "CALLER",
            0x34: "CALLVALUE",
            0x35: "CALLDATALOAD",
            0x36: "CALLDATASIZE",
            0x37: "CALLDATACOPY",
            0x38: "CODESIZE",
            0x39: "CODECOPY",
            0x3a: "GASPRICE",
            0x3b: "EXTCODESIZE",
            0x3c: "EXTCODECOPY",
            0x3d: "RETURNDATASIZE",
            0x3e: "RETURNDATACOPY",
            0x3f: "EXTCODEHASH",
            0x40: "BLOCKHASH",
            0x41: "COINBASE",
            0x42: "TIMESTAMP",
            0x43: "NUMBER",
            0x44: "DIFFICULTY",
            0x45: "GASLIMIT",
            0x46: "CHAINID",
            0x47: "SELFBALANCE",
            0x48: "BASEFEE",
            0x50: "POP",
            0x51: "MLOAD",
            0x52: "MSTORE",
            0x53: "MSTORE8",
            0x54: "SLOAD",
            0x55: "SSTORE",
            0x56: "JUMP",
            0x57: "JUMPI",
            0x58: "PC",
            0x59: "MSIZE",
            0x5a: "GAS",
            0x5b: "JUMPDEST",
            0xf0: "CREATE",
            0xf1: "CALL",
            0xf2: "CALLCODE",
            0xf3: "RETURN",
            0xf4: "DELEGATECALL",
            0xf5: "CREATE2",
            0xfa: "STATICCALL",
            0xfd: "REVERT",
            0xfe: "INVALID",
            0xff: "SELFDESTRUCT",
        }
        yield OPCODES.get(op, f"OP_{op:02x}")


def topk(counter: Counter, k: int) -> List[Tuple[str, int]]:
    return counter.most_common(k)


def count_lines(path: Path) -> Optional[int]:
    try:
        result = subprocess.check_output(["wc", "-l", str(path)], text=True).strip()
        return int(result.split()[0]) - 1
    except Exception:
        return None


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


def write_counts(
    chain: str,
    shard_id: int,
    shard_total: int,
    stats: Dict[str, object],
    sample_rate: float,
    tail_cap: Optional[int],
) -> None:
    selector_all: Counter = stats["selector_all"]
    selector_tail: Counter = stats["selector_tail"]
    opcode_all: Counter = stats["opcode_all"]
    opcode_tail: Counter = stats["opcode_tail"]

    def write_counts_file(path: Path, rows: List[Dict[str, object]]) -> None:
        if not rows:
            return
        fields = list(rows[0].keys())
        with path.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)

    selector_rows = []
    for key in set(selector_all.keys()) | set(selector_tail.keys()):
        selector_rows.append({
            "chain": chain,
            "selector": key,
            "overall_count": selector_all.get(key, 0),
            "tail_count": selector_tail.get(key, 0),
        })

    opcode_rows = []
    for key in set(opcode_all.keys()) | set(opcode_tail.keys()):
        opcode_rows.append({
            "chain": chain,
            "opcode": key,
            "overall_count": opcode_all.get(key, 0),
            "tail_count": opcode_tail.get(key, 0),
        })

    write_counts_file(
        OUT_DIR / f"tail_selector_counts_{chain}_shard{shard_id}.csv",
        selector_rows,
    )
    write_counts_file(
        OUT_DIR / f"tail_opcode_counts_{chain}_shard{shard_id}.csv",
        opcode_rows,
    )

    meta_rows = [{
        "chain": chain,
        "shard_id": shard_id,
        "shard_total": shard_total,
        "rows_used": stats["rows_used"],
        "total_selector_all": stats["total_selector_all"],
        "total_selector_tail": stats["total_selector_tail"],
        "total_opcode_all": stats["total_opcode_all"],
        "total_opcode_tail": stats["total_opcode_tail"],
        "sample_rate": sample_rate,
        "tail_cap": tail_cap if tail_cap is not None else "full",
    }]
    meta_path = OUT_DIR / f"tail_counts_meta_{chain}_shard{shard_id}.csv"
    write_counts_file(meta_path, meta_rows)


def build_selector_rows(chain: str, stats: Dict[str, object]) -> List[Dict[str, object]]:
    selector_rows = []
    selector_all: Counter = stats["selector_all"]
    selector_tail: Counter = stats["selector_tail"]
    total_selector_all = stats["total_selector_all"]
    total_selector_tail = stats["total_selector_tail"]
    rows_used = stats["rows_used"]

    for scope, counter, total in (
        ("overall", selector_all, total_selector_all),
        ("tail", selector_tail, total_selector_tail),
    ):
        for selector, count in topk(counter, 20):
            share = count / total if total else 0.0
            selector_rows.append({
                "chain": chain,
                "scope": scope,
                "selector": selector,
                "count": count,
                "share": round(share, 6),
                "rows_used": rows_used,
            })
    return selector_rows


def build_selector_enrichment(chain: str, stats: Dict[str, object]) -> List[Dict[str, object]]:
    selector_enrich_rows = []
    selector_all: Counter = stats["selector_all"]
    selector_tail: Counter = stats["selector_tail"]
    total_selector_all = stats["total_selector_all"]
    total_selector_tail = stats["total_selector_tail"]
    rows_used = stats["rows_used"]

    for selector, count in selector_tail.most_common(50):
        if count < 20:
            continue
        tail_share = count / total_selector_tail if total_selector_tail else 0.0
        overall_share = selector_all[selector] / total_selector_all if total_selector_all else 0.0
        enrich = (tail_share / overall_share) if overall_share > 0 else None
        selector_enrich_rows.append({
            "chain": chain,
            "selector": selector,
            "tail_count": count,
            "tail_share": round(tail_share, 6),
            "overall_share": round(overall_share, 6),
            "enrichment": round(enrich, 3) if enrich is not None else "NA",
            "rows_used": rows_used,
        })
    return selector_enrich_rows


def build_opcode_enrichment(chain: str, stats: Dict[str, object], sample_rate: float, tail_cap: Optional[int]) -> List[Dict[str, object]]:
    opcode_rows = []
    opcode_all: Counter = stats["opcode_all"]
    opcode_tail: Counter = stats["opcode_tail"]
    total_opcode_all = stats["total_opcode_all"]
    total_opcode_tail = stats["total_opcode_tail"]
    rows_used = stats["rows_used"]

    for op, count in opcode_tail.most_common(50):
        if count < 100:
            continue
        tail_share = count / total_opcode_tail if total_opcode_tail else 0.0
        overall_share = opcode_all[op] / total_opcode_all if total_opcode_all else 0.0
        enrich = (tail_share / overall_share) if overall_share > 0 else None
        opcode_rows.append({
            "chain": chain,
            "opcode": op,
            "tail_count": count,
            "tail_share": round(tail_share, 6),
            "overall_share": round(overall_share, 6),
            "enrichment": round(enrich, 3) if enrich is not None else "NA",
            "rows_used": rows_used,
            "sample_rate": sample_rate,
            "tail_cap": tail_cap or "full",
        })
    return opcode_rows


def process_chain(
    chain: str,
    path: Path,
    cutoff: float,
    sample_rate: float,
    max_rows: Optional[int],
    tail_cap: Optional[int],
    do_selectors: bool,
    do_opcodes: bool,
    with_progress: bool,
    use_wc_total: bool,
    shard_id: int,
    shard_total: int,
) -> Dict[str, object]:
    selector_all = Counter()
    selector_tail = Counter()
    opcode_all = Counter()
    opcode_tail = Counter()
    total_selector_all = 0
    total_selector_tail = 0
    total_opcode_all = 0
    total_opcode_tail = 0

    csv.field_size_limit(2**31 - 1)
    total_rows = count_lines(path) if use_wc_total else None

    with path.open(newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        col = {name: idx for idx, name in enumerate(header)}

        iterator = enumerate(reader)
        if with_progress:
            iterator = tqdm(iterator, total=total_rows, desc=f"{chain} scan", unit="rows")

        tail_seen = 0
        for idx, row in iterator:
            if max_rows is not None and idx >= max_rows:
                break
            address = row[col["address"]].strip()
            if shard_total > 1 and not in_shard(address, shard_total, shard_id):
                continue
            try:
                z = float(row[col["z_total"]])
            except ValueError:
                continue

            if do_selectors:
                sighashes = parse_sighashes(row[col["function_sighashes"]].strip())
                if sighashes:
                    selector_all.update(sighashes)
                    total_selector_all += len(sighashes)
                if z >= cutoff and sighashes:
                    selector_tail.update(sighashes)
                    total_selector_tail += len(sighashes)

            if not do_opcodes:
                continue

            bytecode = normalize_bytecode(row[col["bytecode"]].strip())
            if not bytecode:
                continue

            if z >= cutoff:
                tail_seen += 1
                if tail_cap is None or tail_seen <= tail_cap:
                    for op in decode_opcodes(bytecode):
                        opcode_tail[op] += 1
                        total_opcode_tail += 1

            if in_sample(address, sample_rate):
                for op in decode_opcodes(bytecode):
                    opcode_all[op] += 1
                    total_opcode_all += 1

    return {
        "selector_all": selector_all,
        "selector_tail": selector_tail,
        "opcode_all": opcode_all,
        "opcode_tail": opcode_tail,
        "total_selector_all": total_selector_all,
        "total_selector_tail": total_selector_tail,
        "total_opcode_all": total_opcode_all,
        "total_opcode_tail": total_opcode_tail,
        "rows_used": max_rows or "full",
    }


def build_label_sheet(out_dir: Path) -> None:
    top_path = out_dir / "reuse_cluster_top10_meanz.csv"
    sample_path = out_dir / "reuse_cluster_samples.csv"
    if not top_path.exists() or not sample_path.exists():
        return

    with top_path.open(newline="") as f:
        top_rows = list(csv.DictReader(f))
    with sample_path.open(newline="") as f:
        sample_rows = list(csv.DictReader(f))

    by_hash = defaultdict(list)
    for row in sample_rows:
        by_hash[row["hash_hex"]].append(row)

    out = out_dir / "tail_family_label_sheet.md"
    with out.open("w", encoding="utf-8") as f:
        f.write("# Tail Family Label Sheet (Top mean-z reuse clusters)\n\n")
        f.write("- Fill in candidate labels for each cluster.\n\n")
        for row in top_rows:
            h = row["hash_hex"]
            f.write(f"## Cluster {h}\n")
            f.write(f"- chains: {row['chains']} (count={row['chain_count']}, total={row['total_count']})\n")
            f.write(f"- mean-z: {row['mean_z']}\n")
            f.write(f"- mean bytecode length: {row['mean_byte_len']}\n")
            f.write(f"- mean sig count: {row['mean_sig_count']}\n")
            f.write("- candidate label: _______________________________\n")
            f.write("- notes: _________________________________________\n")
            f.write("- sample addresses:\n")
            for sample in by_hash.get(h, [])[:6]:
                f.write(f"  - {sample['dataset']}: {sample['address']}\n")
            f.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Tail type analysis with progress.")
    parser.add_argument("--chain", choices=["BSC", "Polygon", "Avalanche", "all"], default="all")
    parser.add_argument("--no-selectors", action="store_true")
    parser.add_argument("--no-opcodes", action="store_true")
    parser.add_argument("--tail-cap", type=int, default=50_000)
    parser.add_argument("--max-rows-bsc", type=int, default=MAX_ROWS_DEFAULT["BSC"])
    parser.add_argument("--max-rows-polygon", type=int, default=MAX_ROWS_DEFAULT["Polygon"])
    parser.add_argument("--max-rows-avalanche", type=int, default=MAX_ROWS_DEFAULT["Avalanche"])
    parser.add_argument("--sample-rate-bsc", type=float, default=SAMPLE_RATE_DEFAULT["BSC"])
    parser.add_argument("--sample-rate-polygon", type=float, default=SAMPLE_RATE_DEFAULT["Polygon"])
    parser.add_argument("--sample-rate-avalanche", type=float, default=SAMPLE_RATE_DEFAULT["Avalanche"])
    parser.add_argument("--shard-id", type=int, default=0, help="shard index (0-based)")
    parser.add_argument("--shard-total", type=int, default=1, help="total number of shards")
    parser.add_argument("--label-sheet", action="store_true")
    parser.add_argument("--count-lines", action="store_true", help="use wc -l to estimate total rows for progress bar")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    chains = ["BSC", "Polygon", "Avalanche"] if args.chain == "all" else [args.chain]
    if args.shard_total < 1:
        raise SystemExit("--shard-total must be >= 1")
    if not (0 <= args.shard_id < args.shard_total):
        raise SystemExit("--shard-id must satisfy 0 <= shard-id < shard-total")

    for chain in chains:
        path = CHAIN_FILES[chain]
        cutoff = MAIN_CUTOFF[chain]
        max_rows = {
            "BSC": args.max_rows_bsc,
            "Polygon": args.max_rows_polygon,
            "Avalanche": args.max_rows_avalanche,
        }[chain]
        if max_rows is not None and max_rows <= 0:
            max_rows = None
        sample_rate = {
            "BSC": args.sample_rate_bsc,
            "Polygon": args.sample_rate_polygon,
            "Avalanche": args.sample_rate_avalanche,
        }[chain]

        stats = process_chain(
            chain=chain,
            path=path,
            cutoff=cutoff,
            sample_rate=sample_rate,
            max_rows=max_rows,
            tail_cap=args.tail_cap,
            do_selectors=not args.no_selectors,
            do_opcodes=not args.no_opcodes,
            with_progress=True,
            use_wc_total=args.count_lines,
            shard_id=args.shard_id,
            shard_total=args.shard_total,
        )

        if args.shard_total > 1:
            write_counts(chain, args.shard_id, args.shard_total, stats, sample_rate, args.tail_cap)
            continue

        selector_rows = build_selector_rows(chain, stats) if not args.no_selectors else []
        selector_enrich_rows = build_selector_enrichment(chain, stats) if not args.no_selectors else []
        opcode_rows = build_opcode_enrichment(chain, stats, sample_rate, args.tail_cap) if not args.no_opcodes else []

        if selector_rows:
            merge_rows(OUT_DIR / "tail_selectors_topk.csv", selector_rows, chain)
        if selector_enrich_rows:
            merge_rows(OUT_DIR / "tail_selectors_enrichment.csv", selector_enrich_rows, chain)
        if opcode_rows:
            merge_rows(OUT_DIR / "tail_opcode_enrichment.csv", opcode_rows, chain)

    if args.label_sheet:
        build_label_sheet(OUT_DIR)


if __name__ == "__main__":
    main()
