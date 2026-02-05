import os
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
import torch
import yaml


def load_yaml(path: str | Path) -> Dict[str, Any]:
    path = Path(path)
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)


def get_device(device_name: str | None = None) -> torch.device:
    if device_name:
        return torch.device(device_name)
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


def normalize_bytecode(bytecode: str) -> str:
    if not bytecode:
        return ""
    bytecode = bytecode.strip().lower()
    if bytecode.startswith("0x"):
        bytecode = bytecode[2:]
    if len(bytecode) % 2 != 0:
        bytecode += "0"
    return bytecode


def bytecode_to_tokens(bytecode: str) -> List[int]:
    bytecode = normalize_bytecode(bytecode)
    if not bytecode:
        return []
    try:
        raw = list(bytes.fromhex(bytecode))
    except ValueError:
        return []
    # shift by 1 so that 0 is padding
    return [b + 1 for b in raw]


def chunk_tokens(tokens: List[int], max_chunks: int, chunk_size: int) -> Tuple[torch.Tensor, torch.Tensor]:
    total_capacity = max_chunks * chunk_size
    if len(tokens) > total_capacity:
        tokens = tokens[:total_capacity]
    else:
        tokens = tokens + [0] * (total_capacity - len(tokens))

    input_tensor = torch.tensor(tokens, dtype=torch.long)
    input_matrix = input_tensor.view(max_chunks, chunk_size)
    chunk_mask = (input_matrix.sum(dim=1) == 0)  # True means padding chunk
    return input_matrix, chunk_mask


def compute_feature_stats(
    df: pd.DataFrame,
    feature_cols: List[str],
    bool_cols: List[str] | None = None,
) -> Tuple[List[float], List[float]]:
    bool_cols = bool_cols or []
    df = df.copy()
    for col in bool_cols:
        if col in df.columns:
            df[col] = df[col].astype(int)

    mu_list = []
    sigma_list = []
    for col in feature_cols:
        mu = float(df[col].mean())
        sigma = float(df[col].std(ddof=1))
        if sigma == 0:
            sigma = 1e-9
        mu_list.append(mu)
        sigma_list.append(sigma)
    return mu_list, sigma_list


def ensure_dir(path: str | Path) -> Path:
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    return path


def save_checkpoint(path: str | Path, payload: Dict[str, Any]) -> None:
    path = Path(path)
    ensure_dir(path.parent)
    torch.save(payload, path)


def load_checkpoint(path: str | Path, map_location: str | torch.device | None = None) -> Dict[str, Any]:
    return torch.load(path, map_location=map_location)
