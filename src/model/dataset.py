from __future__ import annotations

from typing import List, Tuple

import pandas as pd
import torch
from torch.utils.data import Dataset

from .utils import bytecode_to_tokens, chunk_tokens


class HObfDataset(Dataset):
    def __init__(
        self,
        df: pd.DataFrame,
        feature_cols: List[str],
        label_col: str,
        max_chunks: int,
        chunk_size: int,
        bytecode_col: str = "bytecode",
    ) -> None:
        self.df = df.reset_index(drop=True)
        self.feature_cols = feature_cols
        self.label_col = label_col
        self.max_chunks = max_chunks
        self.chunk_size = chunk_size
        self.bytecode_col = bytecode_col

        self.features = self.df[feature_cols].values.astype("float32")
        self.labels = self.df[label_col].values.astype("float32")

    def __len__(self) -> int:
        return len(self.df)

    def __getitem__(self, idx: int) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
        bytecode_str = self.df.iloc[idx][self.bytecode_col]
        tokens = bytecode_to_tokens(bytecode_str)
        input_matrix, chunk_mask = chunk_tokens(tokens, self.max_chunks, self.chunk_size)

        feats = torch.tensor(self.features[idx], dtype=torch.float32)
        label = torch.tensor(self.labels[idx], dtype=torch.float32)

        return input_matrix, chunk_mask, feats, label


class HObfInferenceDataset(Dataset):
    def __init__(
        self,
        df: pd.DataFrame,
        max_chunks: int,
        chunk_size: int,
        bytecode_col: str = "bytecode",
    ) -> None:
        self.df = df.reset_index(drop=True)
        self.max_chunks = max_chunks
        self.chunk_size = chunk_size
        self.bytecode_col = bytecode_col

    def __len__(self) -> int:
        return len(self.df)

    def __getitem__(self, idx: int) -> Tuple[torch.Tensor, torch.Tensor, int]:
        bytecode_str = self.df.iloc[idx][self.bytecode_col]
        tokens = bytecode_to_tokens(bytecode_str)
        input_matrix, chunk_mask = chunk_tokens(tokens, self.max_chunks, self.chunk_size)
        return input_matrix, chunk_mask, idx
