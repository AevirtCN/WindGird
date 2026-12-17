"""在验证集（最后 N 周）上评估 Availtr V3.1-Ultra，并给出生产阈值建议。

用法：
    python evaluate.py
    python evaluate.py --ckpt checkpoints/availtr_v3.1_ultra_best.pt --val-files 4
"""

from __future__ import annotations

import argparse
import json
import os

import numpy as np
import torch

from features import FEATURE_DIM
from model import AvailtrV31Ultra
from train import MemmapData, evaluate

HERE = os.path.dirname(os.path.abspath(__file__))


def threshold_for_fpr(y: np.ndarray, s: np.ndarray, max_fpr: float) -> tuple[float, float, float]:
    """返回 (阈值, 该阈值下的 FPR, 该阈值下的 TPR)。"""
    order = np.argsort(-s, kind="mergesort")
    ys = y[order]
    ss = s[order]
    n_neg = max(1, (y == 0).sum())
    n_pos = max(1, (y == 1).sum())
    fp = np.cumsum(ys == 0)
    tp = np.cumsum(ys == 1)
    fpr = fp / n_neg
    ok = np.where(fpr <= max_fpr)[0]
    if len(ok) == 0:
        return 1.0, 0.0, 0.0
    i = ok[-1]
    return float(ss[i]), float(fpr[i]), float(tp[i] / n_pos)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ckpt", default=os.path.join(HERE, "checkpoints", "availtr_v3.1_ultra_best.pt"))
    ap.add_argument("--val-files", type=int, default=4)
    ap.add_argument("--batch", type=int, default=8192)
    args = ap.parse_args()

    with open(os.path.join(HERE, "cache", "meta.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)
    data = MemmapData(
        os.path.join(HERE, "cache", "features.f16"),
        os.path.join(HERE, "cache", "labels.u8"),
        FEATURE_DIM,
    )

    ck = torch.load(args.ckpt, map_location="cpu", weights_only=False)
    cfg = ck["config"]
    model = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"], mid=cfg["mid"])
    model.load_state_dict(ck["model"])

    files = meta["files"]
    val_files = files[-args.val_files:]
    print(f"[eval] ckpt={os.path.basename(args.ckpt)} epoch={ck['epoch'] + 1}")
    print(f"[eval] val weeks: {[f['file'] for f in val_files]}")

    all_y, all_s = [], []
    for f in val_files:
        idx = np.arange(f["offset"], f["offset"] + f["rows"], dtype=np.int64)
        m, s = evaluate(model, data, idx, args.batch)
        y = np.asarray(data.lab[idx]).astype(np.int8)
        all_y.append(y)
        all_s.append(s)
        print(f"  {f['file']}  n={f['rows']:>6} auc={m['auc']:.5f} "
              f"acc={m['acc']:.4f} recall={m['recall']:.4f}")

    y = np.concatenate(all_y)
    s = np.concatenate(all_s)
    from train import binary_metrics
    m = binary_metrics(y, s)

    print("\n=== 汇总（全部验证周）===")
    print(f"AUC              {m['auc']:.5f}")
    print(f"Accuracy@0.5     {m['acc']:.4f}")
    print(f"Precision        {m['precision']:.4f}")
    print(f"Recall           {m['recall']:.4f}")
    print(f"F1               {m['f1']:.4f}")
    print(f"TPR@FPR=1e-3     {m['tpr_at_fpr_1e3']:.4f}")
    print(f"混淆矩阵         tp={m['tp']} fp={m['fp']} tn={m['tn']} fn={m['fn']}")

    thr, fpr, tpr = threshold_for_fpr(y, s, 1e-3)
    print(f"\n生产建议阈值      score >= {thr:.6f}  (FPR={fpr:.5f}, TPR={tpr:.4f})")

    out = {
        "ckpt": os.path.basename(args.ckpt),
        "epoch": ck["epoch"] + 1,
        "metrics": m,
        "operating_point": {"threshold": thr, "fpr": fpr, "tpr": tpr},
        "val_weeks": [f["file"] for f in val_files],
    }
    path = os.path.join(HERE, "logs", "eval_summary.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"\n[eval] 结果写入 {path}")


if __name__ == "__main__":
    main()
