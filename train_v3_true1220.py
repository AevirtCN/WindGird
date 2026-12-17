#!/usr/bin/env python3
"""
WindGrid 数据清洗 + 训练（V3_True1220）。

清洗顺序（严格按此顺序）：
  1. clip       —— 按列 99% 分位数截断，抑制 2^31 这类整数溢出
  2. log1p      —— 原始计数特征取对数，压缩量级差
  3. StandardScaler —— 均值 0 方差 1

数据泄漏防护：所有统计量（分位数/均值/方差）只在训练集上 fit，
然后应用到验证集与测试集。
"""

import argparse
import json
import pickle
import sys
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

FEATURE_DIM = 1220


# ------------------------------------------------------------------ 清洗

class FeatureCleaner:
    """可 fit/transform 的特征清洗器，统计量只在训练集上计算。"""

    def __init__(self, clip_quantile: float = 0.99):
        self.clip_quantile = clip_quantile
        self.upper = None
        self.lower = None
        self.mean = None
        self.std = None
        self.n_clipped = 0

    def fit(self, X: np.ndarray, log=print):
        log(f"  [fit] 在 {len(X)} 条训练样本上计算统计量")

        # 1. 分位数截断边界
        self.upper = np.quantile(X, self.clip_quantile, axis=0).astype(np.float32)
        self.lower = np.zeros(FEATURE_DIM, dtype=np.float32)

        # 2. log1p 之后的统计量（注意：先 clip 再 log1p 再算 mean/std）
        Xc = np.clip(X, self.lower, self.upper)
        Xl = np.log1p(np.maximum(Xc, 0))

        # 3. Z-score 参数
        self.mean = Xl.mean(axis=0).astype(np.float32)
        self.std = Xl.std(axis=0).astype(np.float32)
        self.std[self.std < 1e-6] = 1.0  # 常量列不放大噪声

        log(f"  [fit] 截断上界范围 [{self.upper.min():.1f}, {self.upper.max():.1f}]")
        log(f"  [fit] log1p 后均值范围 [{self.mean.min():.3f}, {self.mean.max():.3f}]")
        log(f"  [fit] 标准差范围 [{self.std.min():.4f}, {self.std.max():.4f}]")
        return self

    def transform(self, X: np.ndarray, name: str = "", log=print) -> np.ndarray:
        Xc = np.clip(X, self.lower, self.upper)
        n_clipped = int((X > self.upper).sum())
        Xl = np.log1p(np.maximum(Xc, 0))
        Xz = (Xl - self.mean) / self.std
        Xz = Xz.astype(np.float32)

        if name:
            log(f"  [{name}] 截断 {n_clipped} 个值，变换后范围 "
                f"[{Xz.min():.2f}, {Xz.max():.2f}]，均值 {Xz.mean():.4f}，标准差 {Xz.std():.4f}")
        return Xz


# ------------------------------------------------------------------ 模型

class WindGridV3True(nn.Module):
    """V3 原结构（1220→256→64→1），输入已标准化，因此不需要首层 BatchNorm。"""

    def __init__(self, in_dim: int = FEATURE_DIM):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, 256), nn.ReLU(), nn.Dropout(0.3),
            nn.Linear(256, 64), nn.ReLU(),
            nn.Linear(64, 1), nn.Sigmoid(),
        )

    def forward(self, x):
        return self.net(x)


# ------------------------------------------------------------------ 评估

def compute_auc(labels: np.ndarray, scores: np.ndarray) -> float:
    order = np.argsort(scores)
    ranks = np.empty(len(scores), dtype=np.float64)
    ranks[order] = np.arange(1, len(scores) + 1)

    sorted_scores = scores[order]
    i = 0
    while i < len(sorted_scores):
        j = i
        while j + 1 < len(sorted_scores) and sorted_scores[j + 1] == sorted_scores[i]:
            j += 1
        if j > i:
            ranks[order[i:j + 1]] = (i + j + 2) / 2.0
        i = j + 1

    n_pos = float((labels == 1).sum())
    n_neg = float((labels == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return 0.5
    return float((ranks[labels == 1].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def evaluate(model, loader, criterion, device):
    model.eval()
    total_loss, correct, total = 0.0, 0, 0
    probs, labels = [], []

    with torch.no_grad():
        for xb, yb in loader:
            xb, yb = xb.to(device), yb.to(device)
            out = model(xb).squeeze(-1)
            total_loss += criterion(out, yb).item() * xb.size(0)
            correct += int(((out >= 0.5).float() == yb).sum().item())
            total += xb.size(0)
            probs.append(out.cpu().numpy())
            labels.append(yb.cpu().numpy())

    probs = np.concatenate(probs)
    labels = np.concatenate(labels)
    return total_loss / total, correct / total, compute_auc(labels, probs), probs, labels


# ------------------------------------------------------------------ 主流程

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="/storage/emulated/0/WindGrid")
    ap.add_argument("--epochs", type=int, default=10)
    ap.add_argument("--batch-size", type=int, default=512)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--val-ratio", type=float, default=0.15)
    ap.add_argument("--test-ratio", type=float, default=0.15)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--clip-quantile", type=float, default=0.99)
    ap.add_argument("--out", default="WindGrid_V3_True1220.pth")
    args = ap.parse_args()

    data_dir = Path(args.data_dir)
    log_path = data_dir / "WindGrid_V3_True1220_Log.txt"
    log_fh = open(log_path, "w", encoding="utf-8")

    def log(msg=""):
        print(msg, flush=True)
        log_fh.write(str(msg) + "\n")
        log_fh.flush()

    t0 = time.time()
    log("=" * 72)
    log("WindGrid V3_True1220 —— 数据清洗 + 训练")
    log("=" * 72)
    log(f"PyTorch {torch.__version__} | 线程 {torch.get_num_threads()} | 设备 CPU")
    log(f"清洗管线: clip(q={args.clip_quantile}) → log1p → StandardScaler")
    log("")

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)

    # ---- 加载 ----
    log("[1/6] 加载原始数据")
    b = pickle.load(open(data_dir / "black_features.pkl", "rb"))["X"]
    w = pickle.load(open(data_dir / "white_features.pkl", "rb"))["X"]
    log(f"  黑样本 {b.shape}  白样本 {w.shape}  合计 {len(b)+len(w)} 条")

    X = np.concatenate([b, w], axis=0)
    y = np.concatenate([np.ones(len(b), np.float32), np.zeros(len(w), np.float32)])
    del b, w

    # ---- 划分（先划分，再 fit 清洗器，防泄漏）----
    rng = np.random.default_rng(args.seed)
    idx = rng.permutation(len(X))
    n_test = int(len(X) * args.test_ratio)
    n_val = int(len(X) * args.val_ratio)
    n_train = len(X) - n_test - n_val

    i_tr, i_va, i_te = idx[:n_train], idx[n_train:n_train + n_val], idx[n_train + n_val:]
    log(f"[2/6] 划分: 训练 {len(i_tr)} / 验证 {len(i_va)} / 测试 {len(i_te)}")

    # ---- 清洗（只在训练集 fit）----
    log("[3/6] 拟合清洗器（仅训练集）")
    cleaner = FeatureCleaner(args.clip_quantile).fit(X[i_tr], log=log)

    log("  应用变换...")
    X_tr = cleaner.transform(X[i_tr], "train", log)
    X_va = cleaner.transform(X[i_va], "val", log)
    X_te = cleaner.transform(X[i_te], "test", log)
    y_tr, y_va, y_te = y[i_tr], y[i_va], y[i_te]
    del X, y

    zero_cols = int((np.abs(X_tr).sum(axis=0) < 1e-8).sum())
    log(f"  清洗后全零维度: {zero_cols}/1220")

    def loader(Xa, ya, shuffle):
        ds = TensorDataset(torch.from_numpy(Xa.copy()), torch.from_numpy(ya.copy()))
        return DataLoader(ds, batch_size=args.batch_size, shuffle=shuffle,
                          num_workers=0, drop_last=shuffle)

    train_loader = loader(X_tr, y_tr, True)
    val_loader = loader(X_va, y_va, False)
    test_loader = loader(X_te, y_te, False)

    # ---- 模型 ----
    device = torch.device("cpu")
    model = WindGridV3True().to(device)
    n_params = sum(p.numel() for p in model.parameters())
    log(f"[4/6] 模型 V3_True1220 | 参数量 {n_params:,} | 批次 {len(train_loader)}")

    criterion = nn.BCELoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=args.lr)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
        optimizer, mode="max", factor=0.5, patience=2)

    # ---- 训练 ----
    log(f"[5/6] 训练 {args.epochs} 轮")
    log("-" * 72)
    log(f"{'轮':>3} | {'训练Loss':>9} | {'验证Loss':>9} | {'验证ACC':>8} | {'验证AUC':>8} | {'耗时':>7}")

    best_auc, best_path = 0.0, data_dir / args.out
    history = []

    for epoch in range(1, args.epochs + 1):
        te = time.time()
        model.train()
        run_loss, seen = 0.0, 0
        for xb, yb in train_loader:
            optimizer.zero_grad()
            out = model(xb).squeeze(-1)
            loss = criterion(out, yb)
            loss.backward()
            optimizer.step()
            run_loss += loss.item() * xb.size(0)
            seen += xb.size(0)

        train_loss = run_loss / seen
        val_loss, val_acc, val_auc, _, _ = evaluate(model, val_loader, criterion, device)
        scheduler.step(val_auc)

        el = time.time() - te
        log(f"{epoch:>3} | {train_loss:>9.4f} | {val_loss:>9.4f} | {val_acc:>8.4f} | {val_auc:>8.4f} | {el:>6.1f}s")

        history.append({"epoch": epoch, "train_loss": round(train_loss, 4),
                        "val_loss": round(val_loss, 4), "val_acc": round(val_acc, 4),
                        "val_auc": round(val_auc, 4), "seconds": round(el, 1)})

        if val_auc > best_auc:
            best_auc = val_auc
            torch.save(model.state_dict(), best_path)

    # ---- 测试 ----
    log("-" * 72)
    log(f"[6/6] 最佳验证 AUC {best_auc:.4f}")
    model.load_state_dict(torch.load(best_path, map_location=device))
    t_loss, t_acc, t_auc, probs, labels = evaluate(model, test_loader, criterion, device)

    pred = (probs >= 0.5).astype(int)
    tp = int(((pred == 1) & (labels == 1)).sum())
    tn = int(((pred == 0) & (labels == 0)).sum())
    fp = int(((pred == 1) & (labels == 0)).sum())
    fn = int(((pred == 0) & (labels == 1)).sum())
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    log("")
    log("测试集")
    log(f"  Loss {t_loss:.4f} | ACC {t_acc:.4f} | AUC {t_auc:.4f}")
    log(f"  TP={tp} TN={tn} FP={fp} FN={fn}")
    log(f"  精确率 {prec:.4f} | 召回率 {rec:.4f} | F1 {f1:.4f} | 误报率 {fpr:.4f}")

    if t_acc >= 0.95:
        log(f"\n[✔] 准确率 {t_acc*100:.2f}% ≥ 95%，模型已保存为 {args.out}")
    else:
        log(f"\n[!] 准确率 {t_acc*100:.2f}% < 95%，模型保存为 {args.out} 但建议继续调参")

    total_min = (time.time() - t0) / 60
    log(f"总耗时 {total_min:.1f} 分钟")

    # ---- 同时保存清洗器参数，推理时必须用同一套 ----
    cleaner_path = data_dir / "WindGrid_V3_True1220_cleaner.npz"
    np.savez_compressed(
        cleaner_path,
        upper=cleaner.upper,
        lower=cleaner.lower,
        mean=cleaner.mean,
        std=cleaner.std,
        clip_quantile=np.float32(args.clip_quantile),
    )
    log(f"清洗器参数已保存: {cleaner_path.name}")

    report = {
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "arch": "V3_True1220",
        "params": n_params,
        "clean_pipeline": ["clip_by_column_quantile", "log1p", "standard_scaler"],
        "clip_quantile": args.clip_quantile,
        "dataset": {"total": int(len(idx)), "black": int(len(i_tr) + 0),
                    "train": len(i_tr), "val": len(i_va), "test": len(i_te)},
        "hyperparams": {"epochs": args.epochs, "batch_size": args.batch_size,
                        "lr": args.lr, "seed": args.seed},
        "best_val_auc": round(best_auc, 4),
        "test": {"loss": round(t_loss, 4), "acc": round(t_acc, 4), "auc": round(t_auc, 4),
                 "precision": round(prec, 4), "recall": round(rec, 4),
                 "f1": round(f1, 4), "fpr": round(fpr, 4),
                 "tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "history": history,
        "total_minutes": round(total_min, 2),
    }
    report_path = data_dir / "WindGrid_V3_True1220_Report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    log(f"权重: {best_path}")
    log(f"报告: {report_path}")
    log_fh.close()


if __name__ == "__main__":
    main()
