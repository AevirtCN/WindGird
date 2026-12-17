"""Availtr V3.1-Ultra 训练脚本（CPU）。

用法：
    python train.py                     # 从头训练 6 个 epoch
    python train.py --epochs 8          # 改轮数
    python train.py --resume            # 从 checkpoints/last.pt 续训
    python train.py --limit-batches 20  # 冒烟测试（每 epoch 只跑 20 个 batch）

产物（training/checkpoints/）：
    availtr_v3.1_ultra_best.pt   验证集 AUC 最好的权重（含归一化无关，输入已是定长向量）
    last.pt                      最后一个 epoch，用于续训
    availtr_v3.1_ultra.onnx      （由 export_onnx.py 生成）
"""

from __future__ import annotations

import argparse
import json
import math
import os
import time

import numpy as np
import torch
import torch.nn as nn

from features import FEATURE_DIM
from model import AvailtrV31Ultra, count_params

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "cache")
CKPT = os.path.join(HERE, "checkpoints")
LOGS = os.path.join(HERE, "logs")


# ---------------------------------------------------------------------------
# 指标
# ---------------------------------------------------------------------------
def _rankdata(x: np.ndarray) -> np.ndarray:
    order = np.argsort(x, kind="mergesort")
    xs = x[order]
    ranks = np.empty(len(x), dtype=np.float64)
    i = 0
    n = len(xs)
    while i < n:
        j = i
        while j + 1 < n and xs[j + 1] == xs[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return ranks


def roc_auc(y: np.ndarray, s: np.ndarray) -> float:
    n_pos = float((y == 1).sum())
    n_neg = float((y == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    r = _rankdata(s)
    return float((r[y == 1].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def tpr_at_fpr(y: np.ndarray, s: np.ndarray, max_fpr: float = 1e-3) -> float:
    """在 FPR <= max_fpr 的约束下能达到的最高 TPR（杀软场景最关心的指标）。"""
    order = np.argsort(-s, kind="mergesort")
    ys = y[order]
    n_pos = max(1, (y == 1).sum())
    n_neg = max(1, (y == 0).sum())
    tp = np.cumsum(ys == 1)
    fp = np.cumsum(ys == 0)
    fpr = fp / n_neg
    ok = fpr <= max_fpr
    if not ok.any():
        return 0.0
    return float((tp[ok] / n_pos).max())


def binary_metrics(y: np.ndarray, s: np.ndarray, thr: float = 0.5) -> dict:
    pred = (s >= thr).astype(np.int8)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = 2 * prec * rec / max(1e-9, prec + rec)
    acc = (tp + tn) / max(1, len(y))
    return {
        "auc": roc_auc(y, s),
        "acc": float(acc),
        "precision": float(prec),
        "recall": float(rec),
        "f1": float(f1),
        "tpr_at_fpr_1e3": tpr_at_fpr(y, s, 1e-3),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
    }


# ---------------------------------------------------------------------------
# 数据
# ---------------------------------------------------------------------------
class MemmapData:
    def __init__(self, feat_path: str, lab_path: str, dim: int):
        # 用 np.load(mmap_mode="r") 而不是 np.memmap：
        # 缓存是 .npy 格式（带头部），np.memmap 会把它当成裸二进制，shape 全是错的。
        self.feat = np.load(feat_path, mmap_mode="r")
        self.lab = np.load(lab_path, mmap_mode="r")
        self.n = self.lab.shape[0]
        assert self.feat.shape == (self.n, dim), (self.feat.shape, self.n, dim)

    def batch(self, idx: np.ndarray):
        x = np.asarray(self.feat[idx], dtype=np.float32)
        y = np.asarray(self.lab[idx], dtype=np.float32)
        return torch.from_numpy(x), torch.from_numpy(y)


def evaluate(model, data: MemmapData, idx: np.ndarray, batch_size: int = 8192) -> tuple[dict, np.ndarray]:
    model.eval()
    scores = np.empty(len(idx), dtype=np.float32)
    with torch.no_grad():
        for start in range(0, len(idx), batch_size):
            part = idx[start:start + batch_size]
            x, _ = data.batch(part)
            scores[start:start + len(part)] = torch.sigmoid(model(x)).numpy()
    y = np.asarray(data.lab[idx]).astype(np.int8)
    return binary_metrics(y, scores), scores


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=6)
    ap.add_argument("--batch", type=int, default=1024)
    ap.add_argument("--lr", type=float, default=2e-3)
    ap.add_argument("--wd", type=float, default=1e-4)
    ap.add_argument("--dropout", type=float, default=0.15)
    ap.add_argument("--width", type=int, default=256)
    ap.add_argument("--hidden", type=int, default=1024)
    ap.add_argument("--mid", type=int, default=512)
    ap.add_argument("--val-files", type=int, default=4)
    ap.add_argument("--threads", type=int, default=0)
    ap.add_argument("--warmup", type=int, default=500)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--limit-batches", type=int, default=0)
    ap.add_argument("--seed", type=int, default=20261202)
    args = ap.parse_args()

    os.makedirs(CKPT, exist_ok=True)
    os.makedirs(LOGS, exist_ok=True)

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    threads = args.threads or min(8, os.cpu_count() or 4)
    torch.set_num_threads(threads)
    if threads >= 2:
        try:
            torch.set_num_interop_threads(max(1, threads // 2))
        except RuntimeError:
            pass

    with open(os.path.join(CACHE, "meta.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)
    assert meta["dim"] == FEATURE_DIM, f"缓存维度 {meta['dim']} != 代码维度 {FEATURE_DIM}，请重新 build_dataset"

    data = MemmapData(
        os.path.join(CACHE, "features.f16"),
        os.path.join(CACHE, "labels.u8"),
        FEATURE_DIM,
    )

    files = meta["files"]
    val_files = max(1, min(args.val_files, len(files) - 1))
    val_start = files[-val_files]["offset"]
    train_idx = np.arange(0, val_start, dtype=np.int64)
    val_idx = np.arange(val_start, data.n, dtype=np.int64)

    print(f"[data] total={data.n} train={len(train_idx)} val={len(val_idx)} "
          f"(最后 {val_files} 周作为验证集)", flush=True)
    print(f"[data] val_pos={int(np.asarray(data.lab[val_idx]).sum())}", flush=True)

    model = AvailtrV31Ultra(
        width=args.width, hidden=args.hidden, mid=args.mid, dropout=args.dropout
    )
    print(f"[model] Availtr V3.1-Ultra params={count_params(model):,} threads={threads}", flush=True)

    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.wd)
    steps_per_epoch = math.ceil(len(train_idx) / args.batch)
    if args.limit_batches:
        steps_per_epoch = min(steps_per_epoch, args.limit_batches)
    total_steps = steps_per_epoch * args.epochs

    def lr_lambda(step: int) -> float:
        if step < args.warmup:
            return max(1e-3, step / max(1, args.warmup))
        prog = (step - args.warmup) / max(1, total_steps - args.warmup)
        return 0.5 * (1.0 + math.cos(math.pi * min(1.0, prog)))

    sched = torch.optim.lr_scheduler.LambdaLR(opt, lr_lambda)

    start_epoch = 0
    best_auc = -1.0
    global_step = 0
    if args.resume and os.path.exists(os.path.join(CKPT, "last.pt")):
        ck = torch.load(os.path.join(CKPT, "last.pt"), map_location="cpu", weights_only=False)
        model.load_state_dict(ck["model"])
        opt.load_state_dict(ck["opt"])
        sched.load_state_dict(ck["sched"])
        start_epoch = ck["epoch"] + 1
        best_auc = ck.get("best_auc", -1.0)
        global_step = ck.get("step", 0)
        print(f"[resume] epoch={start_epoch} best_auc={best_auc:.4f}", flush=True)

    loss_fn = nn.BCEWithLogitsLoss()
    log_path = os.path.join(LOGS, "train_log.csv")
    if not os.path.exists(log_path):
        with open(log_path, "w", encoding="utf-8") as f:
            f.write("step,epoch,loss,lr,elapsed_s\n")

    for epoch in range(start_epoch, args.epochs):
        model.train()
        perm = np.random.permutation(train_idx)
        running = 0.0
        t0 = time.time()
        seen = 0

        for step, start in enumerate(range(0, len(perm), args.batch)):
            if args.limit_batches and step >= args.limit_batches:
                break
            idx = perm[start:start + args.batch]
            x, y = data.batch(idx)

            opt.zero_grad(set_to_none=True)
            logits = model(x)
            loss = loss_fn(logits, y)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            sched.step()
            global_step += 1
            seen += len(idx)
            running += loss.item()

            if (step + 1) % 50 == 0:
                avg = running / 50
                running = 0.0
                lr_now = sched.get_last_lr()[0]
                elapsed = time.time() - t0
                print(
                    f"[train] ep{epoch + 1}/{args.epochs} step {step + 1}/{steps_per_epoch} "
                    f"loss={avg:.4f} lr={lr_now:.2e} {seen / elapsed:.0f} smp/s "
                    f"eta={(steps_per_epoch - step - 1) * elapsed / (step + 1) / 60:.1f}min",
                    flush=True,
                )
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(f"{global_step},{epoch + 1},{avg:.6f},{lr_now:.8f},{elapsed:.1f}\n")

        metrics, _ = evaluate(model, data, val_idx)
        print(
            f"[eval] epoch {epoch + 1} auc={metrics['auc']:.5f} acc={metrics['acc']:.4f} "
            f"f1={metrics['f1']:.4f} recall={metrics['recall']:.4f} "
            f"tpr@fpr1e-3={metrics['tpr_at_fpr_1e3']:.4f} "
            f"cm=[tp={metrics['tp']} fp={metrics['fp']} tn={metrics['tn']} fn={metrics['fn']}]",
            flush=True,
        )
        with open(os.path.join(LOGS, "metrics.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"epoch": epoch + 1, **metrics}) + "\n")

        ck = {
            "model": model.state_dict(),
            "opt": opt.state_dict(),
            "sched": sched.state_dict(),
            "epoch": epoch,
            "step": global_step,
            "best_auc": max(best_auc, metrics["auc"]),
            "metrics": metrics,
            "config": {
                "width": args.width, "hidden": args.hidden, "mid": args.mid,
                "dropout": args.dropout, "dim": FEATURE_DIM, "batch": args.batch,
                "lr": args.lr, "wd": args.wd,
            },
        }
        torch.save(ck, os.path.join(CKPT, "last.pt"))

        if metrics["auc"] > best_auc:
            best_auc = metrics["auc"]
            torch.save(ck, os.path.join(CKPT, "availtr_v3.1_ultra_best.pt"))
            print(f"[ckpt] best updated auc={best_auc:.5f}", flush=True)

    print(f"[done] best_auc={best_auc:.5f} checkpoints -> {CKPT}", flush=True)


if __name__ == "__main__":
    main()
