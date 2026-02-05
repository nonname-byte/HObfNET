from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict

import pandas as pd
import torch
from torch.utils.data import DataLoader

from .dataset import HObfInferenceDataset
from .model import HObfNET
from .utils import get_device, load_checkpoint, load_yaml


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run HObfNET inference")
    parser.add_argument("--config", required=True, help="Path to YAML config")
    parser.add_argument("--dry-run", action="store_true", help="Run a forward pass with random data")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    cfg = load_yaml(args.config)

    device = get_device(cfg.get("device"))

    if args.dry_run:
        device = torch.device("cpu")
        dummy_mu = [0.0] * 8
        dummy_sigma = [1.0] * 8
        model = HObfNET(
            vocab_size=cfg["data"]["vocab_size"],
            mu_list=dummy_mu,
            sigma_list=dummy_sigma,
            d_model=cfg["model"]["d_model"],
            n_head=cfg["model"]["n_head"],
            num_layers=cfg["model"]["num_layers"],
            dropout=cfg["model"]["dropout"],
            chunk_size=cfg["data"]["chunk_size"],
            max_chunks=cfg["data"]["max_chunks"],
        ).to(device)

        bsz = 2
        inputs = torch.randint(0, cfg["data"]["vocab_size"], (bsz, cfg["data"]["max_chunks"], cfg["data"]["chunk_size"]))
        masks = torch.zeros(bsz, cfg["data"]["max_chunks"], dtype=torch.bool)
        outputs, feats, zcalc = model(inputs.to(device), masks.to(device))
        print("dry-run outputs:", outputs.shape, feats.shape, zcalc.shape)
        return

    infer_cfg = cfg["inference"]
    checkpoint = load_checkpoint(infer_cfg["checkpoint"], map_location=device)
    mu_list = checkpoint["mu"]
    sigma_list = checkpoint["sigma"]

    model = HObfNET(
        vocab_size=cfg["data"]["vocab_size"],
        mu_list=mu_list,
        sigma_list=sigma_list,
        d_model=cfg["model"]["d_model"],
        n_head=cfg["model"]["n_head"],
        num_layers=cfg["model"]["num_layers"],
        dropout=cfg["model"]["dropout"],
        chunk_size=cfg["data"]["chunk_size"],
        max_chunks=cfg["data"]["max_chunks"],
    ).to(device)
    model.load_state_dict(checkpoint["model_state"])
    model.eval()

    df = pd.read_csv(infer_cfg["input_csv"]).dropna(subset=["bytecode"])
    dataset = HObfInferenceDataset(
        df,
        max_chunks=cfg["data"]["max_chunks"],
        chunk_size=cfg["data"]["chunk_size"],
        bytecode_col=cfg["data"].get("bytecode_column", "bytecode"),
    )
    loader = DataLoader(
        dataset,
        batch_size=infer_cfg["batch_size"],
        shuffle=False,
        num_workers=infer_cfg.get("num_workers", 0),
    )

    predictions = []
    with torch.no_grad():
        for inputs, masks, _ in loader:
            inputs = inputs.to(device)
            masks = masks.to(device)
            outputs, _, _ = model(inputs, masks)
            predictions.extend(outputs.cpu().tolist())

    df[infer_cfg.get("output_score_column", "z_total")] = predictions
    output_path = Path(infer_cfg["output_csv"])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f"Saved predictions to {output_path}")


if __name__ == "__main__":
    main()
