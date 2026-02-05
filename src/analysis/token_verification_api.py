#!/usr/bin/env python3
"""
Verify token/NFT contracts via explorer APIs (SnowTrace/PolygonScan/BscScan).

Reads a CSV with columns: dataset, category, rank, address, z_total, sig_count.
Writes:
  - CSV summary with verification flags and evidence links
  - JSONL with raw API responses for traceability
"""
import argparse
import json
import os
import time
from typing import Dict, Tuple

import pandas as pd
import requests


CHAIN_CONFIG = {
    "avalanche": {
        "name": "Avalanche C-Chain",
        "api_base": "https://api.snowtrace.io/api",
        "addr_base": "https://snowtrace.io/address/",
        "token_base": "https://snowtrace.io/token/",
        "api_key_env": "SNOWTRACE_API_KEY",
    },
    "polygon": {
        "name": "Polygon",
        "api_base": "https://api.polygonscan.com/api",
        "api_base_v2": "https://api.etherscan.io/v2/api",
        "chainid": 137,
        "addr_base": "https://polygonscan.com/address/",
        "token_base": "https://polygonscan.com/token/",
        "api_key_env": "POLYGONSCAN_API_KEY",
    },
    "bsc": {
        "name": "BSC",
        "api_base": "https://api.bscscan.com/api",
        "api_base_v2": "https://api.etherscan.io/v2/api",
        "chainid": 56,
        "addr_base": "https://bscscan.com/address/",
        "token_base": "https://bscscan.com/token/",
        "api_key_env": "BSCSCAN_API_KEY",
    },
}


def api_call(base_url: str, params: Dict, retries: int = 3, sleep_s: float = 0.25) -> Dict:
    for i in range(retries):
        try:
            resp = requests.get(base_url, params=params, timeout=20)
            data = resp.json()
            if data.get("status") == "1":
                return {"ok": True, "data": data}
            # Rate-limit / transient errors
            msg = str(data.get("message", "")).lower()
            result = str(data.get("result", "")).lower()
            if "rate limit" in msg or "rate limit" in result or "max rate" in result:
                time.sleep(sleep_s + i * sleep_s)
                continue
            return {"ok": False, "data": data}
        except (requests.RequestException, ValueError):
            time.sleep(sleep_s + i * sleep_s)
            continue
    return {"ok": False, "data": {"status": "0", "message": "error", "result": "request failed"}}


def is_v1_deprecated(data: Dict) -> bool:
    result = str(data.get("result", "")).lower()
    return "deprecated v1 endpoint" in result


def parse_sourcecode(result: Dict) -> Tuple[bool, str, bool, str]:
    if not result:
        return False, "", False, ""
    verified = bool(result.get("SourceCode")) and "contract source code not verified" not in str(result.get("ABI", "")).lower()
    contract_name = result.get("ContractName", "") or ""
    is_proxy = str(result.get("Proxy", "0")) == "1"
    impl = result.get("Implementation", "") or ""
    return verified, contract_name, is_proxy, impl


def build_links(chain_key: str, address: str, impl_address: str, has_tracker: bool) -> str:
    cfg = CHAIN_CONFIG[chain_key]
    links = [cfg["addr_base"] + address]
    if has_tracker:
        links.append(cfg["token_base"] + address)
    if impl_address:
        links.append(cfg["addr_base"] + impl_address)
    return " | ".join(links)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify token/NFT contracts via explorer APIs.")
    parser.add_argument("--input", default="Agent/data/case_study_token_candidates_top10.csv")
    parser.add_argument("--output", default="Agent/data/token_verification_api_results.csv")
    parser.add_argument("--raw", default="Agent/data/token_verification_api_raw.jsonl")
    parser.add_argument("--sleep", type=float, default=0.25)
    args = parser.parse_args()

    df = pd.read_csv(args.input)
    results = []

    with open(args.raw, "w", encoding="ascii") as raw_f:
        for row in df.itertuples(index=False):
            chain_key = row.dataset
            address = row.address.lower()
            category = row.category
            cfg = CHAIN_CONFIG.get(chain_key)
            if not cfg:
                continue

            api_key = os.getenv(cfg["api_key_env"]) or ""
            base_url = cfg["api_base"]
            use_v2 = False
            if not api_key and cfg.get("api_base_v2") and os.getenv("ETHERSCAN_API_KEY"):
                api_key = os.getenv("ETHERSCAN_API_KEY", "")
                base_url = cfg["api_base_v2"]
                use_v2 = True

            # 1) Source code / proxy info
            source_params = {
                "module": "contract",
                "action": "getsourcecode",
                "address": address,
                "apikey": api_key,
            }
            if use_v2:
                source_params["chainid"] = cfg["chainid"]
            source_resp = api_call(base_url, source_params, sleep_s=args.sleep)
            if (not source_resp["ok"] and not use_v2 and cfg.get("api_base_v2")
                    and os.getenv("ETHERSCAN_API_KEY") and is_v1_deprecated(source_resp["data"])):
                base_url = cfg["api_base_v2"]
                api_key = os.getenv("ETHERSCAN_API_KEY", "")
                source_params["chainid"] = cfg["chainid"]
                source_resp = api_call(base_url, source_params, sleep_s=args.sleep)
            raw_f.write(json.dumps({
                "chain": chain_key,
                "address": address,
                "endpoint": "getsourcecode",
                "response": source_resp["data"],
            }) + "\n")

            verified = False
            contract_name = ""
            is_proxy = False
            impl = ""
            if source_resp["ok"] and isinstance(source_resp["data"].get("result"), list) and source_resp["data"]["result"]:
                verified, contract_name, is_proxy, impl = parse_sourcecode(source_resp["data"]["result"][0])

            # 2) Token info / tracker
            token_params = {
                "module": "token",
                "action": "tokeninfo",
                "contractaddress": address,
                "apikey": api_key,
            }
            if use_v2 or base_url.endswith("/v2/api"):
                token_params["chainid"] = cfg["chainid"]
            token_resp = api_call(base_url, token_params, sleep_s=args.sleep)
            if (not token_resp["ok"] and base_url != cfg["api_base_v2"] and cfg.get("api_base_v2")
                    and os.getenv("ETHERSCAN_API_KEY") and is_v1_deprecated(token_resp["data"])):
                base_url = cfg["api_base_v2"]
                api_key = os.getenv("ETHERSCAN_API_KEY", "")
                token_params["chainid"] = cfg["chainid"]
                token_resp = api_call(base_url, token_params, sleep_s=args.sleep)
            raw_f.write(json.dumps({
                "chain": chain_key,
                "address": address,
                "endpoint": "tokeninfo",
                "response": token_resp["data"],
            }) + "\n")

            has_tracker = False
            token_name = ""
            token_symbol = ""
            if token_resp["ok"] and isinstance(token_resp["data"].get("result"), list) and token_resp["data"]["result"]:
                has_tracker = True
                token_name = token_resp["data"]["result"][0].get("tokenName", "") or ""
                token_symbol = token_resp["data"]["result"][0].get("symbol", "") or ""

            minted = ""
            if category == "erc721":
                nft_params = {
                    "module": "token",
                    "action": "tokennfttx",
                    "contractaddress": address,
                    "page": 1,
                    "offset": 1,
                    "sort": "asc",
                    "apikey": api_key,
                }
                if use_v2 or base_url.endswith("/v2/api"):
                    nft_params["chainid"] = cfg["chainid"]
                nft_resp = api_call(base_url, nft_params, sleep_s=args.sleep)
                if (not nft_resp["ok"] and base_url != cfg["api_base_v2"] and cfg.get("api_base_v2")
                        and os.getenv("ETHERSCAN_API_KEY") and is_v1_deprecated(nft_resp["data"])):
                    base_url = cfg["api_base_v2"]
                    api_key = os.getenv("ETHERSCAN_API_KEY", "")
                    nft_params["chainid"] = cfg["chainid"]
                    nft_resp = api_call(base_url, nft_params, sleep_s=args.sleep)
                raw_f.write(json.dumps({
                    "chain": chain_key,
                    "address": address,
                    "endpoint": "tokennfttx",
                    "response": nft_resp["data"],
                }) + "\n")
                minted = "yes" if nft_resp["ok"] and nft_resp["data"].get("result") else "no"

            links = build_links(chain_key, address, impl, has_tracker)

            results.append({
                "chain": cfg["name"],
                "dataset": chain_key,
                "category": category,
                "address": address,
                "rank": row.rank,
                "z_total": row.z_total,
                "sig_count": row.sig_count,
                "verified": verified,
                "contract_name": contract_name,
                "token_name": token_name,
                "token_symbol": token_symbol,
                "token_tracker": has_tracker,
                "minted_erc721": minted,
                "is_proxy": is_proxy,
                "impl_address": impl,
                "evidence_links": links,
            })

    out_df = pd.DataFrame(results)
    out_df.to_csv(args.output, index=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
