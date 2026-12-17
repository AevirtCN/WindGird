"""Availtr V3.1-Ultra 量化 + 体积/精度核对。

做两件事：
1. PyTorch 动态量化（Linear -> qint8），产出体积约 1/4 的 int8 权重，用于 Python 侧快速推理。
2. 在验证集抽样上对比 fp32 / int8 的 AUC 与单样本延迟，确认掉点可接受。

用法：
    python quantize.py
    python quantize.py --sample 40000

产物：checkpoints/availtr_v3.1_ultra_int8.pt
"""

from __future__ import annotations

import argparse
import json
import os
import time

import numpy as np
import torch

from features import FEATURE_DIM
from model import AvailtrV31Ultra
from train import MemmapData, roc_auc

HERE = os.path.dirname(os.path.abspath(__file__))


def measure(model, data: MemmapData, idx: np.ndarray, batch: int = 4096) -> tuple[float, float]:
    """返回 (AUC, 每千样本耗时秒)。"""
    model.eval()
    scores = np.empty(len(idx), dtype=np.float32)
    t0 = time.time()
    with torch.no_grad():
        for s in range(0, len(idx), batch):
            part = idx[s:s + batch]
            x = np.asarray(data.feat[part], dtype=np.float32)
            scores[s:s + len(part)] = torch.sigmoid(model(torch.from_numpy(x))).numpy()
    dt = time.time() - t0
    y = np.asarray(data.lab[idx]).astype(np.int8)
    return roc_auc(y, scores), dt / len(idx) * 1000


def size_mb(path: str) -> float:
    return os.path.getsize(path) / 1024 ** 2


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ckpt", default=os.path.join(HERE, "checkpoints", "availtr_v3.1_ultra_best.pt"))
    ap.add_argument("--out", default=os.path.join(HERE, "checkpoints", "availtr_v3.1_ultra_int8.pt"))
    ap.add_argument("--sample", type=int, default=40000)
    args = ap.parse_args()

    ck = torch.load(args.ckpt, map_location="cpu", weights_only=False)
    cfg = ck["config"]
    model = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"], mid=cfg["mid"])
    model.load_state_dict(ck["model"])
    model.eval()

    with open(os.path.join(HERE, "cache", "meta.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)
    data = MemmapData(
        os.path.join(HERE, "cache", "features.f16"),
        os.path.join(HERE, "cache", "labels.u8"),
        FEATURE_DIM,
    )

    # 从验证集（最后 4 周）里均匀抽样
    val_start = meta["files"][-4]["offset"]
    rng = np.random.default_rng(20261202)
    n_val = data.n - val_start
    take = min(args.sample, n_val)
    idx = np.sort(rng.choice(np.arange(val_start, data.n), size=take, replace=False))

    auc_fp32, ms_fp32 = measure(model, data, idx)
    print(f"[fp32] auc={auc_fp32:.5f}  {ms_fp32:.2f} ms / 1000 samples")

    qmodel = torch.quantization.quantize_dynamic(model, {torch.nn.Linear}, dtype=torch.qint8)
    auc_int8, ms_int8 = measure(qmodel, data, idx)
    print(f"[int8] auc={auc_int8:.5f}  {ms_int8:.2f} ms / 1000 samples")
    print(f"[delta] auc {auc_int8 - auc_fp32:+.5f}  speed x{ms_fp32 / max(1e-9, ms_int8):.2f}")

    torch.save(
        {"model": qmodel.state_dict(), "config": cfg, "quantized": "dynamic_int8",
         "fp32_auc": auc_fp32, "int8_auc": auc_int8},
        args.out,
    )
    print(f"[save] {args.out} ({size_mb(args.out):.1f} MB, "
          f"fp32 checkpoint {size_mb(args.ckpt):.1f} MB)")

    if auc_int8 < auc_fp32 - 0.002:
        print("[warn] int8 掉点超过 0.002 AUC，建议线上仍用 fp32 ONNX，int8 仅作备用")


if __name__ == "__main__":
    main()
