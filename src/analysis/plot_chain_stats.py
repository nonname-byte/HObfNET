#!/usr/bin/env python3
"""
Plot chain-level distribution and tail stats charts.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


def style_axes(ax):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", alpha=0.2)


def bar_plot(df, x_col, y_cols, title, ylabel, out_path):
    fig, ax = plt.subplots(figsize=(6.5, 3.6), dpi=300)
    width = 0.8 / len(y_cols)
    x = range(len(df))
    for i, col in enumerate(y_cols):
        ax.bar([v + i * width for v in x], df[col], width=width, label=col)
    ax.set_xticks([v + width * (len(y_cols) - 1) / 2 for v in x])
    ax.set_xticklabels(df[x_col].tolist())
    ax.set_title(title)
    ax.set_ylabel(ylabel)
    ax.legend(frameon=False, fontsize=8)
    style_axes(ax)
    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def single_bar(df, x_col, y_col, title, ylabel, out_path):
    fig, ax = plt.subplots(figsize=(6.0, 3.4), dpi=300)
    ax.bar(df[x_col], df[y_col])
    ax.set_title(title)
    ax.set_ylabel(ylabel)
    style_axes(ax)
    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser(description="Plot chain stats charts.")
    parser.add_argument("--zstats", default="Agent/data/chain_zstats.csv")
    parser.add_argument("--ercproxy", default="Agent/data/chain_erc_proxy_stats.csv")
    parser.add_argument("--reuse", default="Agent/data/cross_chain_tail_reuse_stats.csv")
    parser.add_argument("--out-dir", default="Agent/plots")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    zstats = pd.read_csv(args.zstats)
    ercproxy = pd.read_csv(args.ercproxy)
    reuse = pd.read_csv(args.reuse)

    single_bar(
        zstats,
        "chain",
        "z_p99",
        "Obfuscation score p99 by chain",
        "Obfuscation score (p99)",
        out_dir / "chain_z_p99.png",
    )
    single_bar(
        ercproxy,
        "chain",
        "tail_pct",
        "Tail share (obfuscation score >= 10)",
        "tail share",
        out_dir / "chain_tail_share.png",
    )

    bar_plot(
        ercproxy,
        "chain",
        ["erc20_pct", "erc721_pct", "proxy_pct"],
        "Overall ERC/Proxy ratios",
        "ratio",
        out_dir / "chain_erc_proxy_overall.png",
    )
    bar_plot(
        ercproxy,
        "chain",
        ["tail_erc20_pct", "tail_erc721_pct", "tail_proxy_pct"],
        "Tail ERC/Proxy ratios (obfuscation score >= 10)",
        "ratio within tail",
        out_dir / "chain_erc_proxy_tail.png",
    )

    if not reuse.empty:
        single_bar(
            reuse,
            "chain_pair",
            "jaccard",
            "Tail bytecode reuse (Jaccard)",
            "jaccard",
            out_dir / "chain_tail_reuse_jaccard.png",
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
