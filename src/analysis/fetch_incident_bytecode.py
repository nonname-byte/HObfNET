#!/usr/bin/env python3
"""Fetch runtime bytecode for incident addresses listed in rq4_incidents_dataset.md.

Outputs a CSV with one row per unique (chain, address).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import re
import time
from typing import Dict, Iterable, List, Tuple

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover - fallback
    requests = None
    import urllib.request
    import json

ADDR_RE = re.compile(r"0x[a-fA-F0-9]{40}")

RPC_ENDPOINTS = {
    "BSC": [
        "https://bsc-dataseed.binance.org/",
        "https://bsc-dataseed1.defibit.io/",
        "https://bsc-dataseed1.ninicoin.io/",
    ],
    "Polygon": [
        "https://polygon-rpc.com/",
        "https://rpc.ankr.com/polygon",
        "https://polygon-bor.publicnode.com",
    ],
    "Avalanche": [
        "https://api.avax.network/ext/bc/C/rpc",
        "https://rpc.ankr.com/avalanche",
        "https://avalanche-c-chain.publicnode.com",
    ],
}


def parse_markdown_table(path: str) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("|") or line.startswith("|---"):
                continue
            parts = [p.strip() for p in line.strip("|").split("|")]
            if len(parts) < 7:
                continue
            if parts[0].lower() == "eventname":
                continue
            rows.append(
                {
                    "event": parts[0],
                    "date": parts[1],
                    "chain": parts[2],
                    "contracts": parts[3],
                    "source": parts[4],
                    "evidence": parts[5],
                    "note": parts[6],
                }
            )
    return rows


def extract_addresses(text: str) -> List[str]:
    return [m.lower() for m in ADDR_RE.findall(text or "")]


def hash_bytecode(bytecode: str) -> str:
    return hashlib.sha256(bytecode.encode("ascii")).hexdigest()


def bytecode_len_bytes(bytecode: str) -> int:
    if not bytecode or bytecode == "0x":
        return 0
    if bytecode.startswith("0x"):
        return max(0, (len(bytecode) - 2) // 2)
    return len(bytecode) // 2


def rpc_call_requests(url: str, method: str, params: List) -> Dict:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    resp = requests.post(url, json=payload, timeout=20)
    resp.raise_for_status()
    return resp.json()


def rpc_call_urllib(url: str, method: str, params: List) -> Dict:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:  # nosec
        return json.loads(resp.read().decode("utf-8"))


def fetch_bytecode(chain: str, address: str, endpoints: List[str]) -> Tuple[str, str]:
    last_err = ""
    for url in endpoints:
        try:
            if requests:
                data = rpc_call_requests(url, "eth_getCode", [address, "latest"])
            else:
                data = rpc_call_urllib(url, "eth_getCode", [address, "latest"])
            if "result" in data:
                return data["result"], url
            last_err = str(data)
        except Exception as exc:  # pragma: no cover - network issues
            last_err = str(exc)
            continue
    return "", f"ERROR: {last_err}"


def build_unique_records(rows: Iterable[Dict[str, str]]) -> Dict[Tuple[str, str], Dict[str, str]]:
    records: Dict[Tuple[str, str], Dict[str, str]] = {}
    for row in rows:
        chain = row["chain"].strip()
        for addr in extract_addresses(row.get("contracts", "")):
            key = (chain, addr)
            if key not in records:
                records[key] = {
                    "chain": chain,
                    "address": addr,
                    "events": set(),
                    "event_dates": set(),
                    "evidence_types": set(),
                    "sources": set(),
                }
            records[key]["events"].add(row["event"].strip())
            records[key]["event_dates"].add(row["date"].strip())
            records[key]["evidence_types"].add(row["evidence"].strip())
            records[key]["sources"].add(row["source"].strip())
    # flatten sets to strings
    flat: Dict[Tuple[str, str], Dict[str, str]] = {}
    for key, rec in records.items():
        flat[key] = {
            "chain": rec["chain"],
            "address": rec["address"],
            "events": "; ".join(sorted(rec["events"])) or "",
            "event_dates": "; ".join(sorted(d for d in rec["event_dates"] if d)) or "",
            "evidence_types": "; ".join(sorted(rec["evidence_types"])) or "",
            "sources": "; ".join(sorted(rec["sources"])) or "",
        }
    return flat


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="rq4_incidents_dataset.md")
    parser.add_argument("--output", default="rq4_incident_bytecode.csv")
    parser.add_argument("--delay", type=float, default=0.2)
    args = parser.parse_args()

    rows = parse_markdown_table(args.input)
    records = build_unique_records(rows)

    out_rows: List[Dict[str, str]] = []
    for (chain, address), rec in records.items():
        endpoints = RPC_ENDPOINTS.get(chain, [])
        if not endpoints:
            out_rows.append({**rec, "bytecode": "", "bytecode_len_bytes": "", "bytecode_hash": "", "rpc_url": "", "status": "unsupported_chain"})
            continue
        bytecode, rpc_url = fetch_bytecode(chain, address, endpoints)
        status = "ok" if bytecode and bytecode != "0x" and not rpc_url.startswith("ERROR") else "empty"
        if rpc_url.startswith("ERROR"):
            status = "error"
        out_rows.append({
            **rec,
            "bytecode": bytecode,
            "bytecode_len_bytes": str(bytecode_len_bytes(bytecode)) if bytecode else "",
            "bytecode_hash": hash_bytecode(bytecode) if bytecode else "",
            "rpc_url": rpc_url,
            "status": status,
        })
        time.sleep(args.delay)

    fieldnames = [
        "chain",
        "address",
        "events",
        "event_dates",
        "evidence_types",
        "sources",
        "bytecode",
        "bytecode_len_bytes",
        "bytecode_hash",
        "rpc_url",
        "status",
    ]
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(out_rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
