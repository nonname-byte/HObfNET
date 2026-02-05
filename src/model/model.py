from __future__ import annotations

from typing import List

import torch
import torch.nn as nn


class HObfNET(nn.Module):
    def __init__(
        self,
        vocab_size: int,
        mu_list: List[float],
        sigma_list: List[float],
        d_model: int = 256,
        n_head: int = 4,
        num_layers: int = 2,
        dropout: float = 0.1,
        chunk_size: int = 512,
        max_chunks: int = 32,
    ) -> None:
        super().__init__()

        self.d_model = d_model
        self.chunk_size = chunk_size
        self.max_chunks = max_chunks

        # Byte-level (local) encoder
        self.embedding = nn.Embedding(vocab_size, d_model, padding_idx=0)
        self.local_pos_emb = nn.Parameter(torch.randn(1, chunk_size, d_model))
        local_layer = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=n_head,
            batch_first=True,
            dropout=dropout,
        )
        self.local_encoder = nn.TransformerEncoder(local_layer, num_layers=num_layers)

        # Chunk-level (global) encoder
        self.global_pos_emb = nn.Parameter(torch.randn(1, max_chunks, d_model))
        global_layer = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=n_head,
            batch_first=True,
            dropout=dropout,
        )
        self.global_encoder = nn.TransformerEncoder(global_layer, num_layers=num_layers)

        self.register_buffer("mu_fixed", torch.tensor(mu_list, dtype=torch.float32).unsqueeze(0))
        self.register_buffer("sigma_fixed", torch.tensor(sigma_list, dtype=torch.float32).unsqueeze(0))

        self.feature_predictor = nn.Sequential(
            nn.Linear(d_model, 64),
            nn.ReLU(),
            nn.Linear(64, 8),
        )

        self.regressor = nn.Sequential(
            nn.Linear(d_model + 8 + 1, 64),
            nn.ReLU(),
            nn.Linear(64, 1),
        )

        self._init_weights()

    def _init_weights(self) -> None:
        nn.init.normal_(self.local_pos_emb, mean=0.0, std=0.02)
        nn.init.normal_(self.global_pos_emb, mean=0.0, std=0.02)

    def forward(self, x: torch.Tensor, chunk_mask: torch.Tensor):
        # x: (B, N, L), chunk_mask: (B, N) True=padding
        bsz, num_chunks, chunk_size = x.size()
        if num_chunks != self.max_chunks:
            # allow dynamic chunks but ensure positional embedding broadcast works
            if num_chunks > self.max_chunks:
                x = x[:, : self.max_chunks, :]
                chunk_mask = chunk_mask[:, : self.max_chunks]
                num_chunks = self.max_chunks
            else:
                raise ValueError(
                    f"Input has {num_chunks} chunks, expected {self.max_chunks}."
                )

        # Local encoding
        x_flat = x.reshape(bsz * num_chunks, chunk_size)
        emb = self.embedding(x_flat) + self.local_pos_emb
        local_out = self.local_encoder(emb)
        local_emb = local_out.mean(dim=1)  # (B*N, D)

        # Global encoding
        global_in = local_emb.view(bsz, num_chunks, self.d_model)
        global_in = global_in + self.global_pos_emb[:, :num_chunks, :]
        global_out = self.global_encoder(global_in, src_key_padding_mask=chunk_mask)

        # Masked mean pooling
        valid_mask = (~chunk_mask).unsqueeze(-1).float()
        masked_sum = (global_out * valid_mask).sum(dim=1)
        valid_count = valid_mask.sum(dim=1).clamp(min=1e-9)
        final_emb = masked_sum / valid_count

        # Multi-task head
        pred_features = self.feature_predictor(final_emb)
        z_scores = (pred_features - self.mu_fixed) / self.sigma_fixed
        z_total = z_scores.sum(dim=1, keepdim=True)

        combined = torch.cat([final_emb, pred_features, z_total], dim=1)
        output = self.regressor(combined)

        return output.squeeze(-1), pred_features, z_total
