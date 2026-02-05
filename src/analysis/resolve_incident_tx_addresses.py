#!/usr/bin/env python3
"""
Resolve incident tx hashes into candidate contract addresses using public RPC.
Outputs:
  - candidate addresses per incident/tx
  - tx-level resolution summary
  - raw JSONL RPC responses
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

import requests


TX_RE = re.compile(r"0x[a-fA-F0-9]{64}")

RPC_CONFIG = {
    "BSC": {
        "rpc": "https://bsc-dataseed.binance.org",
        "tx_base": "https://bscscan.com/tx/",
        "addr_base": "https://bscscan.com/address/",
    },
    "Polygon": {
        "rpc": "https://polygon-rpc.com",
        "tx_base": "https://polygonscan.com/tx/",
        "addr_base": "https://polygonscan.com/address/",
    },
    "Avalanche": {
        "rpc": "https://api.avax.network/ext/bc/C/rpc",
        "tx_base": "https://snowtrace.io/tx/",
        "addr_base": "https://snowtrace.io/address/",
    },
}


def extract_tx_hashes(text: str) -> List[str]:
    return [m.lower() for m in TX_RE.findall(text or "")]


def rpc_call(
    session: requests.Session,
    rpc_url: str,
    method: str,
    params: list,
    req_id: int = 1,
    timeout_s: float = 12.0,
    retries: int = 3,
    sleep_s: float = 0.3,
) -> Optional[Dict]:
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
    for i in range(retries):
        try:
            resp = session.post(rpc_url, json=payload, timeout=timeout_s)
            return resp.json()
        except requests.RequestException:
            time.sleep(sleep_s * (1 + i))
    return None


def get_tx(session: requests.Session, rpc_url: str, tx_hash: str, timeout_s: float) -> Optional[Dict]:
    resp = rpc_call(session, rpc_url, "eth_getTransactionByHash", [tx_hash], timeout_s=timeout_s)
    if not resp or "error" in resp:
        return None
    return resp.get("result")


def get_receipt(session: requests.Session, rpc_url: str, tx_hash: str, timeout_s: float) -> Optional[Dict]:
    resp = rpc_call(session, rpc_url, "eth_getTransactionReceipt", [tx_hash], timeout_s=timeout_s)
    if not resp or "error" in resp:
        return None
    return resp.get("result")


def get_code(session: requests.Session, rpc_url: str, address: str, timeout_s: float) -> Optional[str]:
    resp = rpc_call(session, rpc_url, "eth_getCode", [address, "latest"], timeout_s=timeout_s)
    if not resp or "error" in resp:
        return None
    return resp.get("result")


def summarize_log_addresses(logs: Iterable[Dict], max_addrs: int) -> List[Tuple[str, int]]:
    counts: Dict[str, int] = {}
    for log in logs:
        addr = (log.get("address") or "").lower()
        if not addr:
            continue
        counts[addr] = counts.get(addr, 0) + 1
    ranked = sorted(counts.items(), key=lambda x: (-x[1], x[0]))
    return ranked[:max_addrs]


def main() -> int:
    parser = argparse.ArgumentParser(description="Resolve incident tx hashes to candidate addresses.")
    parser.add_argument("--incidents", default="Agent/data/security_incidents_extracted_v2.csv")
    parser.add_argument("--candidates-out", default="Agent/data/security_incidents_tx_candidates.csv")
    parser.add_argument("--tx-out", default="Agent/data/security_incidents_tx_resolved.csv")
    parser.add_argument("--raw-out", default="Agent/data/security_incidents_tx_raw.jsonl")
    parser.add_argument("--max-log-addrs", type=int, default=12)
    parser.add_argument("--timeout", type=float, default=12.0)
    parser.add_argument("--sleep", type=float, default=0.2)
    parser.add_argument("--check-code", action="store_true", help="Check eth_getCode for tx_to/contract addresses.")
    args = parser.parse_args()

    incidents_path = Path(args.incidents)
    with incidents_path.open(newline="", encoding="ascii") as f:
        incident_rows = list(csv.DictReader(f))

    candidates_rows: List[Dict] = []
    tx_rows: List[Dict] = []
    raw_out = Path(args.raw_out)
    raw_out.parent.mkdir(parents=True, exist_ok=True)
    raw_fp = raw_out.open("w", encoding="ascii")

    session = requests.Session()
    seen_tx: Set[Tuple[str, str]] = set()

    for row in incident_rows:
        chain = row.get("chain", "").strip()
        if chain not in RPC_CONFIG:
            continue
        rpc_url = RPC_CONFIG[chain]["rpc"]
        tx_hashes = set()
        tx_hashes.update(extract_tx_hashes(row.get("exploit_tx_hash", "")))
        tx_hashes.update(extract_tx_hashes(row.get("explorer_links", "")))

        for tx_hash in sorted(tx_hashes):
            key = (chain, tx_hash)
            if key in seen_tx:
                continue
            seen_tx.add(key)

            tx = get_tx(session, rpc_url, tx_hash, args.timeout)
            receipt = get_receipt(session, rpc_url, tx_hash, args.timeout)
            raw_fp.write(json.dumps({
                "chain": chain,
                "incident_name": row.get("incident_name", ""),
                "tx_hash": tx_hash,
                "tx": tx,
                "receipt": receipt,
            }) + "\n")

            if not tx or not receipt:
                tx_rows.append({
                    "chain": chain,
                    "incident_name": row.get("incident_name", ""),
                    "tx_hash": tx_hash,
                    "block_number": "",
                    "tx_to": "",
                    "contract_address": "",
                    "log_address_count": "",
                    "status": "rpc_missing",
                    "tx_url": RPC_CONFIG[chain]["tx_base"] + tx_hash,
                })
                continue

            tx_to = (tx.get("to") or "").lower()
            contract_addr = (receipt.get("contractAddress") or "").lower()
            logs = receipt.get("logs", [])
            log_addrs = summarize_log_addresses(logs, args.max_log_addrs)
            block_number = receipt.get("blockNumber") or ""

            tx_rows.append({
                "chain": chain,
                "incident_name": row.get("incident_name", ""),
                "tx_hash": tx_hash,
                "block_number": block_number,
                "tx_to": tx_to,
                "contract_address": contract_addr,
                "log_address_count": str(len({addr for addr, _ in log_addrs})),
                "status": receipt.get("status", ""),
                "tx_url": RPC_CONFIG[chain]["tx_base"] + tx_hash,
            })

            base_candidate = {
                "chain": chain,
                "incident_name": row.get("incident_name", ""),
                "date": row.get("date", ""),
                "protocol": row.get("protocol", ""),
                "exploit_type": row.get("exploit_type", ""),
                "loss_amount_usd": row.get("loss_amount_usd", ""),
                "confidence": row.get("confidence", ""),
                "tx_hash": tx_hash,
                "tx_url": RPC_CONFIG[chain]["tx_base"] + tx_hash,
                "block_number": block_number,
            }

            if tx_to:
                include = True
                if args.check_code:
                    code = get_code(session, rpc_url, tx_to, args.timeout)
                    include = (code is not None) and (code != "0x")
                if include:
                    row_out = dict(base_candidate)
                    row_out.update({
                        "address": tx_to,
                        "role": "tx_to",
                        "log_count": "",
                        "address_url": RPC_CONFIG[chain]["addr_base"] + tx_to,
                    })
                    candidates_rows.append(row_out)

            if contract_addr:
                include = True
                if args.check_code:
                    code = get_code(session, rpc_url, contract_addr, args.timeout)
                    include = (code is not None) and (code != "0x")
                if include:
                    row_out = dict(base_candidate)
                    row_out.update({
                        "address": contract_addr,
                        "role": "contract_create",
                        "log_count": "",
                        "address_url": RPC_CONFIG[chain]["addr_base"] + contract_addr,
                    })
                    candidates_rows.append(row_out)

            for addr, count in log_addrs:
                row_out = dict(base_candidate)
                row_out.update({
                    "address": addr,
                    "role": "log_address",
                    "log_count": str(count),
                    "address_url": RPC_CONFIG[chain]["addr_base"] + addr,
                })
                candidates_rows.append(row_out)

            time.sleep(args.sleep)

    raw_fp.close()

    candidates_out = Path(args.candidates_out)
    candidates_out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "chain",
        "incident_name",
        "date",
        "protocol",
        "exploit_type",
        "loss_amount_usd",
        "confidence",
        "tx_hash",
        "block_number",
        "address",
        "role",
        "log_count",
        "tx_url",
        "address_url",
    ]
    with candidates_out.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in candidates_rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})

    tx_out = Path(args.tx_out)
    tx_out.parent.mkdir(parents=True, exist_ok=True)
    tx_fieldnames = [
        "chain",
        "incident_name",
        "tx_hash",
        "block_number",
        "tx_to",
        "contract_address",
        "log_address_count",
        "status",
        "tx_url",
    ]
    with tx_out.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=tx_fieldnames)
        writer.writeheader()
        for row in tx_rows:
            writer.writerow({k: row.get(k, "") for k in tx_fieldnames})

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
