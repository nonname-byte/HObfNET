# Analysis Scripts

This folder contains the analysis pipeline used for cross-chain measurements (RQ1–RQ4).
Each script exposes `--help` with expected inputs and outputs.

Common inputs:
- Predicted score CSVs with `bytecode` and `z_total` fields.
- Optional features: `is_erc20`, `is_erc721`.

Start with:
- `compute_chain_stats.py`
- `cross_chain_analysis.py`
- `plot_paper_figs.py`
