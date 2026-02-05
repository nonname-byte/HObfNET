#!/usr/bin/env python3
import csv
import os
import time
from pathlib import Path
from typing import Dict, List

import requests


API_KEY = os.getenv("ETHERSCAN_API_KEY", "BWI4793MTZI4HFAWR767E6VD7QV51XTYWN")
BASE_URL = "https://api.etherscan.io/v2/api"

SAMPLE_SIZE = 20
BATCH_SIZE = 5
SLEEP_SEC = 0.35
MAX_RETRIES = 3
RETRY_SLEEP_SEC = 0.8

CANDIDATE_CHAINS = {
    1: "ethereum",
    56: "bsc",
    137: "polygon",
    43114: "avalanche",
    42161: "arbitrum",
    10: "optimism",
    8453: "base",
    250: "fantom",
    100: "gnosis",
    25: "cronos",
    1284: "moonbeam",
    59144: "linea",
    324: "zksync-era",
    81457: "blast",
    534352: "scroll",
    1101: "polygon-zkevm",
    1313161554: "aurora",
    42220: "celo",
}


def sample_addresses(path: Path, sample_size: int) -> List[str]:
    addresses = []
    with path.open(newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        col = {name: idx for idx, name in enumerate(header)}
        for row in reader:
            addr = row[col["address"]].strip()
            bytecode = row[col["bytecode"]].strip()
            if addr and len(bytecode) > 2:
                addresses.append(addr)
            if len(addresses) >= sample_size:
                break
    return addresses


def query_contract_creation(chainid: int, addresses: List[str]) -> Dict:
    params = {
        "chainid": chainid,
        "module": "contract",
        "action": "getcontractcreation",
        "contractaddresses": ",".join(addresses),
        "apikey": API_KEY,
    }
    last_err = None
    for attempt in range(MAX_RETRIES):
        try:
            resp = requests.get(BASE_URL, params=params, timeout=20)
            return resp.json()
        except (requests.RequestException, ValueError) as exc:
            last_err = exc
            time.sleep(RETRY_SLEEP_SEC * (attempt + 1))
    return {
        "status": "error",
        "message": str(last_err),
        "result": None,
    }


def main() -> None:
    datasets = {
        "avalanche": Path("deduplicated_avalanche_pred.csv"),
        "polygon": Path("deduplicated_polygon_pred.csv"),
        "results": Path("deduplicated_results_pred.csv"),
    }

    out_dir = Path("Agent/data")
    out_dir.mkdir(parents=True, exist_ok=True)
    detail_path = out_dir / "chain_probe_details.csv"
    summary_path = out_dir / "chain_probe_summary.csv"

    detail_rows = []
    summary_rows = []

    for name, path in datasets.items():
        sample = sample_addresses(path, SAMPLE_SIZE)
        if not sample:
            continue
        batches = [sample[i : i + BATCH_SIZE] for i in range(0, len(sample), BATCH_SIZE)]
        for chainid, chain_name in CANDIDATE_CHAINS.items():
            total_hit = 0
            ok_calls = 0
            notok_calls = 0
            error_calls = 0
            for batch_index, batch in enumerate(batches):
                data = query_contract_creation(chainid, batch)
                status = data.get("status")
                message = data.get("message")
                result = data.get("result")

                hit = 0
                result_value = ""
                if isinstance(result, list):
                    for entry in result:
                        addr = entry.get("contractAddress", "")
                        if addr:
                            hit += 1
                elif isinstance(result, str):
                    result_value = result

                if status == "1":
                    ok_calls += 1
                elif status == "error":
                    error_calls += 1
                else:
                    notok_calls += 1

                total_hit += hit
                detail_rows.append({
                    "dataset": name,
                    "chainid": chainid,
                    "chain": chain_name,
                    "batch_index": batch_index,
                    "status": status,
                    "message": message,
                    "result_type": type(result).__name__,
                    "result_value": result_value,
                    "hit_count": hit,
                    "sample_addresses": ",".join(batch),
                })
                time.sleep(SLEEP_SEC)

            if ok_calls > 0:
                summary_status = "ok"
            elif error_calls > 0 and notok_calls == 0:
                summary_status = "error"
            else:
                summary_status = "notok"

            summary_rows.append({
                "dataset": name,
                "chainid": chainid,
                "chain": chain_name,
                "hit_count": total_hit,
                "sample_size": len(sample),
                "status": summary_status,
                "ok_calls": ok_calls,
                "notok_calls": notok_calls,
                "error_calls": error_calls,
            })

    with detail_path.open("w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "dataset",
                "chainid",
                "chain",
                "batch_index",
                "status",
                "message",
                "result_type",
                "result_value",
                "hit_count",
                "sample_addresses",
            ],
        )
        writer.writeheader()
        writer.writerows(detail_rows)

    with summary_path.open("w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "dataset",
                "chainid",
                "chain",
                "hit_count",
                "sample_size",
                "status",
                "ok_calls",
                "notok_calls",
                "error_calls",
            ],
        )
        writer.writeheader()
        writer.writerows(summary_rows)


if __name__ == "__main__":
    main()
