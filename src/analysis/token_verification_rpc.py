#!/usr/bin/env python3
"""
Verify token/NFT contracts via public RPC endpoints (no explorer API keys).

Reads a CSV with columns: dataset, category, rank, address, z_total, sig_count.
Writes:
  - CSV summary with on-chain metadata (name/symbol/totalSupply) and evidence links
  - JSONL raw RPC responses for traceability
"""
import argparse
import json
import time
from typing import Dict, Optional

import pandas as pd
import requests


RPC_CONFIG = {
    "avalanche": {
        "name": "Avalanche C-Chain",
        "rpc": "https://api.avax.network/ext/bc/C/rpc",
        "addr_base": "https://snowtrace.io/address/",
        "token_base": "https://snowtrace.io/token/",
    },
    "polygon": {
        "name": "Polygon",
        "rpc": "https://polygon-rpc.com",
        "addr_base": "https://polygonscan.com/address/",
        "token_base": "https://polygonscan.com/token/",
    },
    "bsc": {
        "name": "BSC",
        "rpc": "https://bsc-dataseed.binance.org",
        "addr_base": "https://bscscan.com/address/",
        "token_base": "https://bscscan.com/token/",
    },
}


SIG = {
    "name": "0x06fdde03",
    "symbol": "0x95d89b41",
    "decimals": "0x313ce567",
    "totalSupply": "0x18160ddd",
    "supportsInterface": "0x01ffc9a7",
}

# Transfer(address,address,uint256)
TRANSFER_SIG = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
ZERO_TOPIC = "0x" + "0" * 64

# ERC721 interface id
ERC721_INTERFACE_ID = "80ac58cd"
MAX_UINT256 = 2**256 - 1


def rpc_call(session: requests.Session, rpc_url: str, method: str, params: list, req_id: int = 1, timeout_s: float = 12.0) -> Dict:
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
    resp = session.post(rpc_url, json=payload, timeout=timeout_s)
    return resp.json()


def eth_call(session: requests.Session, rpc_url: str, to_addr: str, data_hex: str, timeout_s: float) -> Optional[str]:
    try:
        resp = rpc_call(session, rpc_url, "eth_call", [{"to": to_addr, "data": data_hex}, "latest"], timeout_s=timeout_s)
    except requests.RequestException:
        return None
    if "error" in resp:
        return None
    return resp.get("result")


def eth_get_code(session: requests.Session, rpc_url: str, to_addr: str, timeout_s: float) -> Optional[str]:
    try:
        resp = rpc_call(session, rpc_url, "eth_getCode", [to_addr, "latest"], timeout_s=timeout_s)
    except requests.RequestException:
        return None
    if "error" in resp:
        return None
    return resp.get("result")


def eth_block_number(session: requests.Session, rpc_url: str, timeout_s: float) -> Optional[int]:
    try:
        resp = rpc_call(session, rpc_url, "eth_blockNumber", [], timeout_s=timeout_s)
    except requests.RequestException:
        return None
    if "error" in resp:
        return None
    num_hex = resp.get("result")
    if not num_hex:
        return None
    try:
        return int(num_hex, 16)
    except ValueError:
        return None


def eth_get_logs(session: requests.Session, rpc_url: str, params: Dict, timeout_s: float) -> Optional[Dict]:
    try:
        resp = rpc_call(session, rpc_url, "eth_getLogs", [params], timeout_s=timeout_s)
    except requests.RequestException:
        return None
    return resp


def decode_uint(hex_str: Optional[str]) -> Optional[int]:
    if not hex_str or hex_str == "0x":
        return None
    try:
        return int(hex_str, 16)
    except ValueError:
        return None


def decode_string(hex_str: Optional[str]) -> Optional[str]:
    if not hex_str or hex_str == "0x":
        return None
    data = hex_str[2:]
    if len(data) < 64:
        return None
    try:
        offset = int(data[0:64], 16) * 2
        if offset + 64 > len(data):
            return None
        length = int(data[offset:offset + 64], 16) * 2
        start = offset + 64
        end = start + length
        if end > len(data):
            return None
        raw = bytes.fromhex(data[start:end])
        return raw.decode("utf-8", errors="ignore").strip("\x00") or None
    except ValueError:
        return None


def supports_erc721(session: requests.Session, rpc_url: str, address: str, timeout_s: float) -> Optional[bool]:
    data = SIG["supportsInterface"] + ERC721_INTERFACE_ID.rjust(64, "0")
    out = eth_call(session, rpc_url, address, data, timeout_s)
    val = decode_uint(out)
    if val is None:
        return None
    return val != 0


def build_links(cfg: Dict, address: str) -> str:
    return cfg["addr_base"] + address


def scan_mint_logs(session: requests.Session, rpc_url: str, address: str, start_block: int, end_block: int,
                   timeout_s: float, chunk_size: int) -> Dict:
    current = start_block
    found = False
    count = 0
    first_block = None
    error_msg = ""
    while current <= end_block:
        chunk_end = min(current + chunk_size - 1, end_block)
        params = {
            "fromBlock": hex(current),
            "toBlock": hex(chunk_end),
            "address": address,
            "topics": [TRANSFER_SIG, ZERO_TOPIC],
        }
        resp = eth_get_logs(session, rpc_url, params, timeout_s)
        if resp is None:
            error_msg = "request_failed"
            break
        if "error" in resp:
            msg = str(resp.get("error", {}).get("message", "rpc_error"))
            if chunk_size > 1000 and ("range" in msg.lower() or "limit" in msg.lower() or "too many" in msg.lower()):
                chunk_size = max(1000, chunk_size // 2)
                continue
            error_msg = msg
            break
        logs = resp.get("result", [])
        if logs:
            found = True
            count += len(logs)
            try:
                first_block = int(logs[0].get("blockNumber", "0x0"), 16)
            except ValueError:
                first_block = None
            break
        current = chunk_end + 1
    return {
        "found": found,
        "count": count,
        "first_block": first_block,
        "error": error_msg,
        "scan_start": start_block,
        "scan_end": end_block,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify token/NFT contracts via public RPC.")
    parser.add_argument("--input", default="Agent/data/case_study_token_candidates_top10.csv")
    parser.add_argument("--output", default="Agent/data/token_verification_rpc_results.csv")
    parser.add_argument("--raw", default="Agent/data/token_verification_rpc_raw.jsonl")
    parser.add_argument("--strong-output", default="Agent/data/token_verification_rpc_strong_final.csv")
    parser.add_argument("--sleep", type=float, default=0.2)
    parser.add_argument("--timeout", type=float, default=12.0)
    parser.add_argument("--scan-logs", action="store_true", help="Scan recent blocks for ERC721 mint Transfer logs.")
    parser.add_argument("--log-scan-blocks", type=int, default=200000)
    parser.add_argument("--log-chunk", type=int, default=20000)
    args = parser.parse_args()

    df = pd.read_csv(args.input)
    results = []

    session = requests.Session()
    latest_block_cache: Dict[str, Optional[int]] = {}
    with open(args.raw, "w", encoding="ascii") as raw_f:
        for row in df.itertuples(index=False):
            chain_key = row.dataset
            category = row.category
            address = row.address.lower()
            cfg = RPC_CONFIG.get(chain_key)
            if not cfg:
                continue

            rpc_url = cfg["rpc"]

            code = eth_get_code(session, rpc_url, address, args.timeout)
            is_contract = bool(code and code != "0x")

            name = decode_string(eth_call(session, rpc_url, address, SIG["name"], args.timeout))
            symbol = decode_string(eth_call(session, rpc_url, address, SIG["symbol"], args.timeout))
            decimals = None
            if category == "erc20":
                decimals = decode_uint(eth_call(session, rpc_url, address, SIG["decimals"], args.timeout))
            total_supply = decode_uint(eth_call(session, rpc_url, address, SIG["totalSupply"], args.timeout))

            erc721_support = None
            minted = ""
            minted_evidence = ""
            mint_log_found = None
            mint_log_count = None
            mint_log_first_block = None
            log_scan_error = ""
            log_scan_from = None
            log_scan_to = None
            total_supply_is_max = total_supply == MAX_UINT256 if total_supply is not None else False
            if category == "erc721":
                erc721_support = supports_erc721(session, rpc_url, address, args.timeout)
                if total_supply is not None:
                    minted = "yes" if total_supply > 0 else "no"
                    minted_evidence = "totalSupply"
                elif args.scan_logs:
                    latest = latest_block_cache.get(chain_key)
                    if latest is None:
                        latest = eth_block_number(session, rpc_url, args.timeout)
                        latest_block_cache[chain_key] = latest
                    if latest is not None:
                        log_scan_from = max(0, latest - args.log_scan_blocks + 1)
                        log_scan_to = latest
                        scan = scan_mint_logs(
                            session,
                            rpc_url,
                            address,
                            log_scan_from,
                            log_scan_to,
                            args.timeout,
                            args.log_chunk,
                        )
                        mint_log_found = scan["found"]
                        mint_log_count = scan["count"]
                        mint_log_first_block = scan["first_block"]
                        log_scan_error = scan["error"]
                        if mint_log_found:
                            minted = "yes"
                            minted_evidence = "mint_log"
                        else:
                            minted = "unknown"
                            minted_evidence = "log_scan_no_hits" if not log_scan_error else "log_scan_error"
                    else:
                        minted = "unknown"
                        minted_evidence = "no_latest_block"
                else:
                    minted = "unknown"
                    minted_evidence = "not_scanned"

            raw_f.write(json.dumps({
                "chain": chain_key,
                "address": address,
                "code": code,
                "name": name,
                "symbol": symbol,
                "decimals": decimals,
                "total_supply": total_supply,
                "erc721_support": erc721_support,
                "total_supply_is_max": total_supply_is_max,
                "mint_log_found": mint_log_found,
                "mint_log_count": mint_log_count,
                "mint_log_first_block": mint_log_first_block,
                "log_scan_from": log_scan_from,
                "log_scan_to": log_scan_to,
                "log_scan_error": log_scan_error,
            }) + "\n")

            results.append({
                "chain": cfg["name"],
                "dataset": chain_key,
                "category": category,
                "address": address,
                "rank": row.rank,
                "z_total": row.z_total,
                "sig_count": row.sig_count,
                "is_contract": is_contract,
                "name": name,
                "symbol": symbol,
                "decimals": decimals,
                "total_supply": total_supply,
                "total_supply_is_max": total_supply_is_max,
                "erc721_support": erc721_support,
                "minted_erc721": minted,
                "minted_evidence": minted_evidence,
                "mint_log_found": mint_log_found,
                "mint_log_count": mint_log_count,
                "mint_log_first_block": mint_log_first_block,
                "log_scan_from": log_scan_from,
                "log_scan_to": log_scan_to,
                "log_scan_error": log_scan_error,
                "evidence_link": build_links(cfg, address),
            })

            time.sleep(args.sleep)

    out_df = pd.DataFrame(results)
    out_df.to_csv(args.output, index=False)
    if args.strong_output:
        strong = out_df[
            (
                (out_df["category"] == "erc20")
                & (out_df["name"].notna())
                & (out_df["total_supply"].notna())
                & (out_df["total_supply"] > 0)
            )
            | (
                (out_df["category"] == "erc721")
                & (out_df["minted_erc721"] == "yes")
            )
        ].copy()
        strong.to_csv(args.strong_output, index=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
