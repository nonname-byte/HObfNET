from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict

import numpy as np
import pandas as pd
import torch
from torch.utils.data import DataLoader

from .dataset import HObfDataset
from .metrics import mae, mape, mse, pcc
from .model import HObfNET
from .utils import (
    compute_feature_stats,
    ensure_dir,
    get_device,
    load_checkpoint,
    load_yaml,
    save_checkpoint,
    set_seed,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train HObfNET")
    parser.add_argument("--config", required=True, help="Path to YAML config")
    parser.add_argument("--dry-run", action="store_true", help="Run a forward pass with random data")
    return parser.parse_args()


def build_dataloaders(cfg: Dict) -> tuple[DataLoader, DataLoader | None]:
    data_cfg = cfg["data"]
    feature_cols = data_cfg["feature_columns"]
    label_col = data_cfg["label_column"]
    bytecode_col = data_cfg.get("bytecode_column", "bytecode")
    bool_cols = data_cfg.get("bool_feature_columns", [])

    train_df = pd.read_csv(data_cfg["train_csv"]).dropna(subset=["bytecode"])
    val_df = None
    if data_cfg.get("val_csv"):
        val_df = pd.read_csv(data_cfg["val_csv"]).dropna(subset=["bytecode"])

    for col in bool_cols:
        if col in train_df.columns:
            train_df[col] = train_df[col].astype(int)
        if val_df is not None and col in val_df.columns:
            val_df[col] = val_df[col].astype(int)

    train_ds = HObfDataset(
        train_df,
        feature_cols=feature_cols,
        label_col=label_col,
        max_chunks=data_cfg["max_chunks"],
        chunk_size=data_cfg["chunk_size"],
        bytecode_col=bytecode_col,
    )
    val_ds = None
    if val_df is not None:
        val_ds = HObfDataset(
            val_df,
            feature_cols=feature_cols,
            label_col=label_col,
            max_chunks=data_cfg["max_chunks"],
            chunk_size=data_cfg["chunk_size"],
            bytecode_col=bytecode_col,
        )

    train_loader = DataLoader(
        train_ds,
        batch_size=cfg["training"]["batch_size"],
        shuffle=True,
        num_workers=cfg["training"].get("num_workers", 0),
    )
    val_loader = None
    if val_ds is not None:
        val_loader = DataLoader(
            val_ds,
            batch_size=cfg["training"].get("eval_batch_size", cfg["training"]["batch_size"]),
            shuffle=False,
            num_workers=cfg["training"].get("num_workers", 0),
        )
    return train_loader, val_loader


def evaluate(model: HObfNET, loader: DataLoader, device: torch.device) -> Dict[str, float]:
    model.eval()
    ys = []
    preds = []
    with torch.no_grad():
        for inputs, masks, feats, labels in loader:
            inputs = inputs.to(device)
            masks = masks.to(device)
            labels = labels.to(device)
            outputs, _, _ = model(inputs, masks)
            ys.append(labels.cpu().numpy())
            preds.append(outputs.cpu().numpy())
    y_true = np.concatenate(ys, axis=0)
    y_pred = np.concatenate(preds, axis=0)
    return {
        "mae": mae(y_true, y_pred),
        "mse": mse(y_true, y_pred),
        "mape": mape(y_true, y_pred),
        "pcc": pcc(y_true, y_pred),
    }


def main() -> None:
    args = parse_args()
    cfg = load_yaml(args.config)
    set_seed(cfg.get("seed", 42))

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

    data_cfg = cfg["data"]
    feature_cols = data_cfg["feature_columns"]
    bool_cols = data_cfg.get("bool_feature_columns", [])

    train_df = pd.read_csv(data_cfg["train_csv"]).dropna(subset=["bytecode"])
    mu_list, sigma_list = compute_feature_stats(train_df, feature_cols, bool_cols)

    model = HObfNET(
        vocab_size=data_cfg["vocab_size"],
        mu_list=mu_list,
        sigma_list=sigma_list,
        d_model=cfg["model"]["d_model"],
        n_head=cfg["model"]["n_head"],
        num_layers=cfg["model"]["num_layers"],
        dropout=cfg["model"]["dropout"],
        chunk_size=data_cfg["chunk_size"],
        max_chunks=data_cfg["max_chunks"],
    ).to(device)

    train_loader, val_loader = build_dataloaders(cfg)

    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=cfg["training"]["lr"],
        weight_decay=cfg["training"]["weight_decay"],
    )
    criterion = torch.nn.MSELoss()

    best_val = float("inf")
    for epoch in range(cfg["training"]["epochs"]):
        model.train()
        losses = []
        for inputs, masks, feats, labels in train_loader:
            inputs = inputs.to(device)
            masks = masks.to(device)
            feats = feats.to(device)
            labels = labels.to(device)

            optimizer.zero_grad()
            outputs, pred_feats, z_calc = model(inputs, masks)
            loss_main = criterion(outputs, labels)
            loss_aux = criterion(z_calc.squeeze(-1), labels)
            loss_feat = criterion(pred_feats, feats)
            total_loss = (
                loss_main
                + cfg["training"]["lambda_aux"] * loss_aux
                + cfg["training"]["lambda_feature"] * loss_feat
            )
            total_loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), cfg["training"]["grad_clip"])
            optimizer.step()
            losses.append(total_loss.item())

        avg_loss = float(np.mean(losses)) if losses else float("nan")
        print(f"Epoch {epoch+1}: train loss={avg_loss:.4f}")

        if val_loader:
            metrics = evaluate(model, val_loader, device)
            print(
                f"  val: MAE={metrics['mae']:.4f}, MSE={metrics['mse']:.4f}, MAPE={metrics['mape']:.2f}%, PCC={metrics['pcc']:.4f}"
            )
            if metrics["mse"] < best_val:
                best_val = metrics["mse"]
                ckpt = {
                    "model_state": model.state_dict(),
                    "mu": mu_list,
                    "sigma": sigma_list,
                    "config": cfg,
                }
                out_dir = ensure_dir(cfg["training"]["output_dir"])
                save_checkpoint(out_dir / cfg["training"]["save_name"], ckpt)
        else:
            ckpt = {
                "model_state": model.state_dict(),
                "mu": mu_list,
                "sigma": sigma_list,
                "config": cfg,
            }
            out_dir = ensure_dir(cfg["training"]["output_dir"])
            save_checkpoint(out_dir / cfg["training"]["save_name"], ckpt)


if __name__ == "__main__":
    main()
