# HObfNET: Cross-Chain Obfuscation Scoring

<p align="center">
  <img src="assets/View_STORY.png" width="95%" alt="HObfNET story overview" />
</p>

## English

HObfNET is a hierarchical attention model that approximates ObfProbe to enable **million-scale, cross-chain obfuscation scoring**. This repository packages the **training/inference code** and the **analysis scripts** used to derive cross-chain findings (tail risk profile, reuse, incident alignment). **No large datasets or pretrained weights are included.**

### Repository Structure
```
hobfnet-open-source/
  assets/           # story overview figure
  src/model/        # HObfNET training + inference
  src/analysis/     # cross-chain analysis scripts (RQ1–RQ4)
  configs/          # default YAML config
  data/README.md    # data format (no data included)
  weights/README.md # weights policy
```

### Quickstart
**Install dependencies**
```bash
pip install -r requirements.txt
```

**Train**
```bash
python -m src.model.train --config configs/hobfnet_default.yaml
```

**Inference**
```bash
python -m src.model.infer --config configs/hobfnet_default.yaml
```

**Dry-run (no data needed)**
```bash
python -m src.model.train --config configs/hobfnet_default.yaml --dry-run
python -m src.model.infer --config configs/hobfnet_default.yaml --dry-run
```

### Data Format
See `data/README.md` for required CSV columns.

### Analysis Scripts (RQ1–RQ4)
The scripts in `src/analysis/` are the cleaned versions of our internal analysis pipeline, e.g.:
- `compute_chain_stats.py` (distribution + tail stats)
- `cross_chain_analysis.py` (reuse and tail analysis)
- `map_security_incidents.py` (incident alignment)
- `plot_paper_figs.py` (paper figures)

Each script exposes CLI flags (run `--help`), and expects CSV inputs consistent with `data/README.md`.

### Anonymous Release
This repository is released under double-blind policy. Citation information will be provided after review.

---

## 中文

HObfNET 是一个分层注意力模型，用于近似 ObfProbe，从而实现**跨链大规模混淆得分推理**。本仓库包含**训练/推理代码**和**跨链分析脚本**（RQ1–RQ4），**不包含大数据与预训练权重**。

### 目录结构
```
hobfnet-open-source/
  assets/           # 故事全景图
  src/model/        # HObfNET 训练 + 推理
  src/analysis/     # 跨链分析脚本（RQ1–RQ4）
  configs/          # 默认配置文件
  data/README.md    # 数据格式说明（不含数据）
  weights/README.md # 权重说明
```

### 快速开始
**安装依赖**
```bash
pip install -r requirements.txt
```

**训练**
```bash
python -m src.model.train --config configs/hobfnet_default.yaml
```

**推理**
```bash
python -m src.model.infer --config configs/hobfnet_default.yaml
```

**无数据自检**
```bash
python -m src.model.train --config configs/hobfnet_default.yaml --dry-run
python -m src.model.infer --config configs/hobfnet_default.yaml --dry-run
```

### 数据格式
请参考 `data/README.md`。

### 分析脚本（RQ1–RQ4）
`src/analysis/` 内为跨链分析脚本，例如：
- `compute_chain_stats.py`：分布与尾部统计
- `cross_chain_analysis.py`：复用与尾部分析
- `map_security_incidents.py`：事件对齐
- `plot_paper_figs.py`：论文作图

脚本均提供命令行参数，运行 `--help` 查看。

### 匿名说明
本仓库按双盲政策开源，引用信息将在评审结束后补充。

---

## License
- Code: MIT (`LICENSE`)
- Figures/Docs: CC BY 4.0 (`LICENSE-CC-BY-4.0`)
# HObfNET
# HObfNET
