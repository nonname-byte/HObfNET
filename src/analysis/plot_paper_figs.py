#!/usr/bin/env python3
"""
Generate paper figures with obfuscation-score wording and save to paper figs.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


CHAIN_ORDER = ["BSC", "Polygon", "Avalanche"]
CHAIN_ORDER_WITH_ETH = ["Ethereum", "BSC", "Polygon", "Avalanche"]


def normalize_chain(value: str) -> str:
    if value is None:
        return ""
    key = value.strip().lower()
    if key in {"results", "bsc"}:
        return "BSC"
    if key in {"polygon", "matic"}:
        return "Polygon"
    if key in {"avalanche", "avax"}:
        return "Avalanche"
    return value


def style_axes(ax):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", alpha=0.2)


def save_fig(fig, out_dirs, filename):
    for out_dir in out_dirs:
        out_dir.mkdir(parents=True, exist_ok=True)
        fig.savefig(out_dir / filename, bbox_inches="tight")


def plot_missing_fields(summary_df, out_dirs):
    df = summary_df.copy()
    df["chain"] = df["dataset"].map(normalize_chain)
    df = df[df["chain"].isin(CHAIN_ORDER)]
    df = df.set_index("chain").loc[CHAIN_ORDER].reset_index()
    df["missing_block_pct"] = 100 * df["missing_block_number"] / df["rows"]
    df["missing_sighash_pct"] = 100 * df["missing_sighashes"] / df["rows"]

    fig, ax = plt.subplots(figsize=(6.2, 3.4), dpi=300)
    x = range(len(df))
    width = 0.35
    ax.bar([v - width / 2 for v in x], df["missing_block_pct"], width=width, label="block_number")
    ax.bar([v + width / 2 for v in x], df["missing_sighash_pct"], width=width, label="function_sighashes")
    ax.set_xticks(list(x))
    ax.set_xticklabels(df["chain"])
    ax.set_ylabel("Missing rate (%)")
    ax.set_title("Missing field rates")
    ax.legend(frameon=False, fontsize=8)
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "missing_fields_rates.png")
    plt.close(fig)


def plot_chain_quantiles(q_df, out_dirs):
    df = q_df.copy()
    if "chain" not in df.columns:
        df["chain"] = df["dataset"].map(normalize_chain)
    df = df[df["chain"].isin(CHAIN_ORDER_WITH_ETH)]
    df = df.set_index("chain").loc[CHAIN_ORDER_WITH_ETH].reset_index()

    fig, ax = plt.subplots(figsize=(6.2, 3.4), dpi=300)
    quant_cols = [("p50", "p50"), ("p90", "p90"), ("p95", "p95"), ("p99", "p99")]
    width = 0.8 / len(quant_cols)
    x = range(len(df))
    for i, (col, label) in enumerate(quant_cols):
        ax.bar([v + i * width for v in x], df[col], width=width, label=label)
    ax.set_xticks([v + width * (len(quant_cols) - 1) / 2 for v in x])
    ax.set_xticklabels(df["chain"])
    ax.set_ylabel("Obfuscation score")
    ax.set_title("Obfuscation score quantiles by chain")
    ax.legend(frameon=False, fontsize=8, ncol=2)
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "chain_z_quantiles.png")
    plt.close(fig)


def plot_threshold_shares(cross_df, out_dirs):
    df = cross_df.copy()
    df["dataset_label"] = df["dataset"].map(normalize_chain)
    df["threshold_label"] = df["threshold_source"].map(normalize_chain)
    df = df[df["dataset_label"].isin(CHAIN_ORDER) & df["threshold_label"].isin(CHAIN_ORDER)]

    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.2), dpi=300, sharey=True)
    for ax, quantile in zip(axes, [0.95, 0.99]):
        sub = df[df["quantile"] == quantile]
        pivot = sub.pivot(index="threshold_label", columns="dataset_label", values="share_ge")
        pivot = pivot.reindex(index=CHAIN_ORDER, columns=CHAIN_ORDER).fillna(0.0) * 100

        x = range(len(pivot.index))
        width = 0.8 / len(pivot.columns)
        for i, col in enumerate(pivot.columns):
            ax.bar([v + i * width for v in x], pivot[col], width=width, label=col)
        ax.set_xticks([v + width * (len(pivot.columns) - 1) / 2 for v in x])
        ax.set_xticklabels(pivot.index.tolist())
        ax.set_title(f"Share ≥ p{int(quantile * 100)} thresholds")
        ax.set_ylabel("Share (%)")
        style_axes(ax)

    axes[1].legend(frameon=False, fontsize=8, bbox_to_anchor=(1.02, 1.0), loc="upper left")
    fig.tight_layout()
    save_fig(fig, out_dirs, "chain_threshold_shares.png")
    plt.close(fig)


def plot_ks_distances(pair_df, out_dirs):
    df = pair_df.copy()
    df["pair"] = df.apply(
        lambda r: f"{normalize_chain(r['dataset_a'])}-{normalize_chain(r['dataset_b'])}",
        axis=1,
    )
    fig, ax = plt.subplots(figsize=(5.8, 3.2), dpi=300)
    ax.bar(df["pair"], df["ks_d"])
    ax.set_title("KS distance (obfuscation score)")
    ax.set_ylabel("KS distance")
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "z_ks_distances.png")
    plt.close(fig)


def plot_directional_overlap(overlap_df, out_dirs):
    df = overlap_df.copy()
    df["pair"] = df.apply(
        lambda r: f"{normalize_chain(r['dataset_a'])} ↔ {normalize_chain(r['dataset_b'])}",
        axis=1,
    )
    fig, ax = plt.subplots(figsize=(6.4, 3.2), dpi=300)
    x = range(len(df))
    width = 0.35
    ax.bar([v - width / 2 for v in x], df["share_a_in_b"] * 100, width=width, label="A → B")
    ax.bar([v + width / 2 for v in x], df["share_b_in_a"] * 100, width=width, label="B → A")
    ax.set_xticks(list(x))
    ax.set_xticklabels(df["pair"])
    ax.set_ylabel("Directional overlap (%)")
    ax.set_title("Directional bytecode overlap")
    ax.legend(frameon=False, fontsize=8)
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "overlap_directional.png")
    plt.close(fig)


def plot_reuse_jaccard(overlap_df, out_dirs):
    df = overlap_df.copy()
    df["pair"] = df.apply(
        lambda r: f"{normalize_chain(r['dataset_a'])}-{normalize_chain(r['dataset_b'])}",
        axis=1,
    )
    fig, ax = plt.subplots(figsize=(5.8, 3.2), dpi=300)
    ax.bar(df["pair"], df["jaccard"])
    ax.set_ylabel("Jaccard")
    ax.set_title("Bytecode reuse (Jaccard)")
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "bytecode_reuse_jaccard.png")
    plt.close(fig)


def plot_tail_reuse_jaccard(tail_df, out_dirs):
    df = tail_df.copy()
    fig, ax = plt.subplots(figsize=(5.8, 3.2), dpi=300)
    ax.bar(df["chain_pair"], df["jaccard"])
    ax.set_ylabel("Jaccard")
    ax.set_title("Tail reuse (Top 1%)")
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "chain_tail_reuse_jaccard.png")
    plt.close(fig)


def plot_erc_proxy(erc_df, out_dirs):
    df = erc_df.copy()
    df["chain"] = df["chain"].map(normalize_chain)
    df = df[df["chain"].isin(CHAIN_ORDER)]
    df = df.set_index("chain").loc[CHAIN_ORDER].reset_index()

    fig, ax = plt.subplots(figsize=(6.2, 3.4), dpi=300)
    width = 0.8 / 3
    x = range(len(df))
    ax.bar([v for v in x], df["erc20_pct"] * 100, width=width, label="ERC20")
    ax.bar([v + width for v in x], df["erc721_pct"] * 100, width=width, label="ERC721")
    ax.bar([v + 2 * width for v in x], df["proxy_pct"] * 100, width=width, label="Proxy")
    ax.set_xticks([v + width for v in x])
    ax.set_xticklabels(df["chain"])
    ax.set_ylabel("Share (%)")
    ax.set_title("Overall ERC/Proxy ratios")
    ax.legend(frameon=False, fontsize=8)
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "chain_erc_proxy_overall.png")
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(6.2, 3.4), dpi=300)
    ax.bar([v for v in x], df["tail_erc20_pct"] * 100, width=width, label="ERC20")
    ax.bar([v + width for v in x], df["tail_erc721_pct"] * 100, width=width, label="ERC721")
    ax.bar([v + 2 * width for v in x], df["tail_proxy_pct"] * 100, width=width, label="Proxy")
    ax.set_xticks([v + width for v in x])
    ax.set_xticklabels(df["chain"])
    ax.set_ylabel("Share within tail (%)")
    ax.set_title("Tail ERC/Proxy ratios (Top 1%)")
    ax.legend(frameon=False, fontsize=8)
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "chain_erc_proxy_tail.png")
    plt.close(fig)


def plot_reuse_cluster_boxplot(cluster_df, out_dirs):
    df = cluster_df.copy()
    df = df[df["mean_z"].notna()]
    groups = [df[df["chain_count"] == count]["mean_z"] for count in sorted(df["chain_count"].unique())]
    labels = [str(count) for count in sorted(df["chain_count"].unique())]

    fig, ax = plt.subplots(figsize=(5.8, 3.2), dpi=300)
    ax.boxplot(groups, labels=labels, showfliers=False)
    ax.set_xlabel("Chains per cluster")
    ax.set_ylabel("Mean obfuscation score")
    ax.set_title("Reuse cluster mean score by chain count")
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "reuse_cluster_meanz_boxplot.png")
    plt.close(fig)


def plot_incident_match_rates(evidence_df, out_dirs):
    df = evidence_df.copy()
    df["chain"] = df["chain"].map(normalize_chain)
    df = df[df["chain"].isin(CHAIN_ORDER)]
    totals = df.groupby("chain")["match_status"].count()
    found = df[df["match_status"] == "found"].groupby("chain")["match_status"].count()
    rates = (found / totals * 100).reindex(CHAIN_ORDER).fillna(0.0)

    fig, ax = plt.subplots(figsize=(5.8, 3.2), dpi=300)
    ax.bar(rates.index, rates.values)
    ax.set_ylabel("Found rate (%)")
    ax.set_title("Incident match coverage by chain")
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "incident_match_rates.png")
    plt.close(fig)


def plot_incident_match_types(evidence_df, out_dirs):
    df = evidence_df.copy()
    df = df[df["match_status"] == "found"]
    counts = df["role"].value_counts()
    label_map = {
        "log_address": "log address",
        "tx_to": "tx_to",
        "contract_create": "contract create",
        "victim": "victim",
        "attacker": "attacker",
    }
    labels = [label_map.get(name, name) for name in counts.index]

    fig, ax = plt.subplots(figsize=(5.8, 3.2), dpi=300)
    ax.bar(labels, counts.values)
    ax.set_ylabel("Matched addresses")
    ax.set_title("Matched addresses by resolution type")
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "incident_match_types.png")
    plt.close(fig)


def plot_token_contrast(contrast_df, out_dirs):
    df = contrast_df.copy()
    df["category"] = df["category"].str.replace("_", " ")
    df["bytecode_kb"] = df["bytecode_len_bytes"] / 1024.0
    palette = {
        "top overall": "#1f77b4",
        "top erc20": "#ff7f0e",
        "top erc721": "#2ca02c",
    }

    fig, ax = plt.subplots(figsize=(6.0, 3.4), dpi=300)
    for category, group in df.groupby("category"):
        ax.scatter(
            group["bytecode_kb"],
            group["sig_density_per_kb"],
            label=category,
            alpha=0.9,
            s=30,
            color=palette.get(category, None),
        )
    ax.set_xlabel("Bytecode length (KB)")
    ax.set_ylabel("Signature density (per KB)")
    ax.set_title("Signature density vs. bytecode length")
    ax.legend(frameon=False, fontsize=8)
    style_axes(ax)
    fig.tight_layout()
    save_fig(fig, out_dirs, "token_contrast_siglen.png")
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate paper figures.")
    parser.add_argument("--out-dir", default="els-cas-templates/figs")
    parser.add_argument("--mirror-dir", default="Agent/plots")
    args = parser.parse_args()

    out_dirs = [Path(args.out_dir)]
    mirror_dir = Path(args.mirror_dir)
    if mirror_dir:
        out_dirs.append(mirror_dir)

    summary = pd.read_csv("Agent/data/summary_stats_all.csv")
    chain_stats = pd.read_csv("Agent/data/chain_zstats.csv")
    eth_stats = pd.read_csv("Agent/data/eth_zstats.csv")
    z_cross = pd.read_csv("Agent/data/z_cross_thresholds.csv")
    z_pairwise = pd.read_csv("Agent/data/z_pairwise_stats.csv")
    ercproxy = pd.read_csv("Agent/data/chain_erc_proxy_stats.csv")
    reuse_overlap = pd.read_csv("Agent/data/bytecode_reuse_overlaps.csv")
    reuse_tail = pd.read_csv("Agent/data/cross_chain_tail_reuse_stats.csv")
    reuse_clusters = pd.read_csv("Agent/data/reuse_cluster_stats.csv")
    incidents = pd.read_csv("Agent/data/security_incidents_evidence_chain.csv")
    token_contrast = pd.read_csv("Agent/data/case_study_token_contrast.csv")

    z_quantiles = pd.concat([eth_stats, chain_stats], ignore_index=True)
    z_quantiles = z_quantiles.rename(
        columns={
            "z_median": "p50",
            "z_p90": "p90",
            "z_p95": "p95",
            "z_p99": "p99",
        }
    )[["chain", "p50", "p90", "p95", "p99"]]

    plot_missing_fields(summary, out_dirs)
    plot_chain_quantiles(z_quantiles, out_dirs)
    plot_threshold_shares(z_cross, out_dirs)
    plot_ks_distances(z_pairwise, out_dirs)
    plot_directional_overlap(reuse_overlap, out_dirs)
    plot_reuse_jaccard(reuse_overlap, out_dirs)
    plot_tail_reuse_jaccard(reuse_tail, out_dirs)
    plot_erc_proxy(ercproxy, out_dirs)
    plot_reuse_cluster_boxplot(reuse_clusters, out_dirs)
    plot_incident_match_rates(incidents, out_dirs)
    plot_incident_match_types(incidents, out_dirs)
    plot_token_contrast(token_contrast, out_dirs)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
