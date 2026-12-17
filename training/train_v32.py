"""Availtr V3.1-Ultra -> V3.2-Ultra 增量训练（theZoo 全量家族注入）。

思路
----
V3.1 是在 2023-09 ~ 2024-09 的 Win64 EMBER 语料上训出来的（104 万样本，
val AUC 0.99802）。theZoo 提供的是 2000~2015 年的 263 个真实恶意家族、
1930 个可用二进制，其中 881 个是 PE（其余是 APK / ELF / Mach-O / BAT / JS，
不在 V3.1 的 Win64 定义域内，只评估不训练）。

增量训练的关键是「别忘本」：
  1) 只取 theZoo 的 PE 子集参与训练；
  2) 每步 batch 里 81% 来自原语料的锚点样本（正负各半），19% 来自 theZoo；
  3) theZoo 侧做 hard-example 采样——V3.1 打分越低的样本权重越大；
  4) 低学习率（1.5e-4）+ 2~3 epoch + 余弦退火，只做微调不做重训；
  5) 保存门槛：原 val AUC 不得比 V3.1 掉超过 0.001，在此前提下最大化 theZoo 检出。

产物
----
checkpoints/availtr_v3.2_ultra_best.pt
logs/v32_train.log / logs/v32_eval.json
"""

from __future__ import annotations

import json
import math
import os
import pickle
import time
import urllib.request

import numpy as np
import torch
import torch.nn as nn

from features import FEATURE_DIM, OFFSETS
from model import AvailtrV31Ultra, count_params
from train import MemmapData, binary_metrics, evaluate, roc_auc, tpr_at_fpr

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "cache")
CKPT = os.path.join(HERE, "checkpoints")
LOGS = os.path.join(HERE, "logs")
ZOO = os.path.join(HERE, "cache_thezoo")

BASE_CKPT = os.path.join(CKPT, "availtr_v3.1_ultra_best.pt")
OUT_CKPT = os.path.join(CKPT, "availtr_v3.2_ultra_best.pt")

ZOO_URLS = {
    "thezoo_X.f16.npy": "https://aka.doubaocdn.com/s/Tc96HU1Cru",
    "thezoo_meta.pkl": "https://aka.doubaocdn.com/s/oEIbrcPQy3",
}

# 训练超参
EPOCHS = 3
STEPS_PER_EPOCH = 150
BATCH = 1024
ZOO_PER_BATCH = 192          # 18.75% 来自 theZoo
ANCHOR = 200_000             # 从原语料抽的锚点数量
LR = 1.5e-4
WD = 1e-4
HARD_POWER = 3.0             # 硬样本权重上限倍数
SEED = 20261214

_logfh = None


def log(msg: str) -> None:
    global _logfh
    print(msg, flush=True)
    if _logfh is not None:
        _logfh.write(msg + "\n")
        _logfh.flush()


def ensure_zoo() -> None:
    os.makedirs(ZOO, exist_ok=True)
    for name, url in ZOO_URLS.items():
        path = os.path.join(ZOO, name)
        if os.path.exists(path) and os.path.getsize(path) > 1024:
            log(f"[zoo] 已存在 {name} ({os.path.getsize(path) / 1024 ** 2:.1f} MB)")
            continue
        log(f"[zoo] 下载 {name} ...")
        req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
        with urllib.request.urlopen(req, timeout=180) as r, open(path, "wb") as f:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
        log(f"[zoo] 完成 {name} ({os.path.getsize(path) / 1024 ** 2:.1f} MB)")


def load_zoo():
    x = np.load(os.path.join(ZOO, "thezoo_X.f16.npy"))
    with open(os.path.join(ZOO, "thezoo_meta.pkl"), "rb") as f:
        meta = pickle.load(f)
    assert x.shape[1] == FEATURE_DIM, x.shape
    fam = np.array(meta["families"])
    pe = x[:, OFFSETS["general"] + 2].astype(np.float32) > 0.5
    return x, fam, pe


@torch.no_grad()
def score_np(model, x: np.ndarray, batch: int = 8192) -> np.ndarray:
    model.eval()
    out = np.empty(len(x), dtype=np.float32)
    for s in range(0, len(x), batch):
        part = torch.from_numpy(np.asarray(x[s:s + batch], dtype=np.float32))
        out[s:s + len(part)] = torch.sigmoid(model(part)).numpy()
    return out


def zoo_report(scores: np.ndarray, fam: np.ndarray, pe: np.ndarray, thr: float = 0.5) -> dict:
    rep = {}
    for tag, mask in (("pe", pe), ("nonpe", ~pe)):
        if mask.sum() == 0:
            continue
        s = scores[mask]
        rep[tag] = {
            "n": int(mask.sum()),
            "families": int(len(set(fam[mask]))),
            "mean_prob": float(s.mean()),
            "median_prob": float(np.median(s)),
            "tpr@0.5": float((s >= thr).mean()),
            "tpr@0.9": float((s >= 0.9).mean()),
        }
    # 家族级：家族内最高分作为该家族得分（杀软按样本告警，家族看最易检出的那个）
    fams = sorted(set(fam[pe]))
    fam_best = {}
    for f in fams:
        m = pe & (fam == f)
        fam_best[f] = float(scores[m].max())
    missed = {k: v for k, v in fam_best.items() if v < 0.5}
    rep["pe_family_coverage"] = {
        "families": len(fams),
        "covered@0.5": len(fams) - len(missed),
        "missed_families": dict(sorted(missed.items(), key=lambda kv: kv[1])[:25]),
    }
    return rep


def main() -> None:
    global _logfh
    os.makedirs(LOGS, exist_ok=True)
    os.makedirs(CKPT, exist_ok=True)
    _logfh = open(os.path.join(LOGS, "v32_train.log"), "w", encoding="utf-8")

    torch.manual_seed(SEED)
    np.random.seed(SEED)
    torch.set_num_threads(min(12, os.cpu_count() or 4))
    rng = np.random.default_rng(SEED)

    ensure_zoo()

    with open(os.path.join(CACHE, "meta.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)
    data = MemmapData(os.path.join(CACHE, "features.f16"),
                      os.path.join(CACHE, "labels.u8"), FEATURE_DIM)
    val_start = meta["files"][-4]["offset"]
    log(f"[data] cache total={data.n} val_start={val_start}")

    # ---- 加载 V3.1 ----
    ck = torch.load(BASE_CKPT, map_location="cpu", weights_only=False)
    cfg = ck["config"]
    model = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"],
                            mid=cfg["mid"], dropout=cfg["dropout"])
    model.load_state_dict(ck["model"])
    model.eval()
    log(f"[base] V3.1 epoch={ck.get('epoch')} params={count_params(model):,} "
        f"val_auc={ck.get('metrics', {}).get('auc')}")

    # ---- 基线：cache 验证集 + theZoo ----
    val_idx = np.arange(val_start, data.n, dtype=np.int64)
    t0 = time.time()
    base_metrics, _ = evaluate(model, data, val_idx)
    log(f"[base] cache-val auc={base_metrics['auc']:.5f} "
        f"tpr@fpr1e-3={base_metrics['tpr_at_fpr_1e3']:.4f} ({time.time() - t0:.0f}s)")

    zx, fam, pe = load_zoo()
    base_zoo = score_np(model, zx)
    base_rep = zoo_report(base_zoo, fam, pe)
    log(f"[base] theZoo PE n={base_rep['pe']['n']} "
        f"tpr@0.5={base_rep['pe']['tpr@0.5']:.4f} "
        f"mean={base_rep['pe']['mean_prob']:.4f} "
        f"家族覆盖 {base_rep['pe_family_coverage']['covered@0.5']}/"
        f"{base_rep['pe_family_coverage']['families']}")
    log(f"[base] theZoo 非PE n={base_rep['nonpe']['n']} "
        f"tpr@0.5={base_rep['nonpe']['tpr@0.5']:.4f}（不计入训练）")

    # ---- 训练集 ----
    train_pool = np.arange(0, val_start, dtype=np.int64)
    anchor = np.sort(rng.choice(train_pool, min(ANCHOR, len(train_pool)), replace=False))
    anchor_lab = np.asarray(data.lab[anchor]).astype(np.float32)
    log(f"[data] anchor={len(anchor)} pos={int(anchor_lab.sum())}")

    zpe_idx = np.where(pe)[0]
    zpe_x = zx[zpe_idx].astype(np.float32)
    # hard-example 权重：V3.1 打分越低权重越大
    p = np.clip(base_zoo[zpe_idx], 0.0, 1.0)
    w = 1.0 + (HARD_POWER - 1.0) * (1.0 - p) ** 2
    w = (w / w.sum()).astype(np.float64)
    log(f"[data] theZoo PE={len(zpe_idx)} 权重范围 {w.min():.5f}~{w.max():.5f}，"
        f"V3.1 漏报(<0.5) {int((p < 0.5).sum())}")

    opt = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=WD)
    total_steps = EPOCHS * STEPS_PER_EPOCH
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: 0.5 * (1.0 + math.cos(math.pi * min(1.0, s / max(1, total_steps)))))
    # theZoo 全是正样本，anchor 是 1:1，混合后正样本偏多，用 pos_weight 拉回来
    n_pos = 0.81 * BATCH * 0.5 + 0.19 * BATCH
    n_neg = 0.81 * BATCH * 0.5
    pos_weight = torch.tensor([n_neg / max(1e-6, n_pos)], dtype=torch.float32)
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    log(f"[train] epochs={EPOCHS} steps/ep={STEPS_PER_EPOCH} batch={BATCH} "
        f"lr={LR} pos_weight={pos_weight.item():.3f}")

    n_anchor = BATCH - ZOO_PER_BATCH
    best = {"score": -1e9, "epoch": -1, "val": base_metrics, "zoo": base_rep}
    history = []

    for epoch in range(1, EPOCHS + 1):
        model.train()
        run = 0.0
        t0 = time.time()
        for step in range(1, STEPS_PER_EPOCH + 1):
            ia = rng.choice(anchor, n_anchor, replace=False)
            iz = rng.choice(len(zpe_idx), ZOO_PER_BATCH, replace=False, p=w)
            xa, ya = data.batch(ia)
            xz = torch.from_numpy(zpe_x[iz])
            x = torch.cat([xa, xz], dim=0)
            y = torch.cat([ya, torch.ones(ZOO_PER_BATCH)], dim=0)

            opt.zero_grad(set_to_none=True)
            loss = loss_fn(model(x), y)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            sched.step()
            run += loss.item()
            if step % 25 == 0:
                log(f"[train] ep{epoch} {step}/{STEPS_PER_EPOCH} "
                    f"loss={run / 25:.4f} lr={sched.get_last_lr()[0]:.2e} "
                    f"{time.time() - t0:.0f}s")
                run = 0.0

        m, _ = evaluate(model, data, val_idx)
        zs = score_np(model, zx)
        rep = zoo_report(zs, fam, pe)
        log(f"[eval] ep{epoch} val_auc={m['auc']:.5f} (base {base_metrics['auc']:.5f}) "
            f"tpr@1e-3={m['tpr_at_fpr_1e3']:.4f} | theZoo PE tpr@0.5="
            f"{rep['pe']['tpr@0.5']:.4f} mean={rep['pe']['mean_prob']:.4f} "
            f"覆盖 {rep['pe_family_coverage']['covered@0.5']}/"
            f"{rep['pe_family_coverage']['families']}")

        history.append({
            "epoch": epoch, "val_auc": m["auc"],
            "val_tpr1e3": m["tpr_at_fpr_1e3"],
            "zoo_pe_tpr": rep["pe"]["tpr@0.5"],
            "zoo_pe_mean": rep["pe"]["mean_prob"],
            "zoo_pe_cov": rep["pe_family_coverage"]["covered@0.5"],
        })

        ok = m["auc"] >= base_metrics["auc"] - 1e-3
        score = rep["pe"]["mean_prob"] + 0.5 * rep["pe"]["tpr@0.5"]
        if ok and score > best["score"]:
            best = {"score": score, "epoch": epoch, "val": m, "zoo": rep}
            torch.save({
                "model": model.state_dict(),
                "config": cfg,
                "epoch": epoch,
                "metrics": m,
                "base_metrics": base_metrics,
                "zoo_metrics": rep,
                "base_zoo_metrics": base_rep,
                "lineage": "availtr_v3.1_ultra_best.pt + theZoo(263 families, 1930 samples, 881 PE)",
                "train": {"epochs": EPOCHS, "steps_per_epoch": STEPS_PER_EPOCH,
                          "batch": BATCH, "zoo_per_batch": ZOO_PER_BATCH,
                          "anchor": int(len(anchor)), "lr": LR, "wd": WD,
                          "hard_power": HARD_POWER, "seed": SEED},
            }, OUT_CKPT)
            log(f"[ckpt] 保存 V3.2 (ep{epoch}, score={score:.4f})")
        elif not ok:
            log(f"[skip] ep{epoch} val AUC 掉太多（{m['auc']:.5f} < "
                f"{base_metrics['auc'] - 1e-3:.5f}），不保存")

    summary = {
        "base": {"val": base_metrics, "zoo": base_rep},
        "best_epoch": best["epoch"],
        "best_val": best["val"],
        "best_zoo": best["zoo"],
        "history": history,
        "eval_time": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    with open(os.path.join(LOGS, "v32_eval.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    log("=" * 68)
    log(f"[done] best epoch={best['epoch']} val_auc={best['val']['auc']:.5f} "
        f"(V3.1 {base_metrics['auc']:.5f}, Δ{best['val']['auc'] - base_metrics['auc']:+.5f})")
    log(f"[done] theZoo PE 检出率 {base_rep['pe']['tpr@0.5']:.4f} -> "
        f"{best['zoo']['pe']['tpr@0.5']:.4f}，家族覆盖 "
        f"{base_rep['pe_family_coverage']['covered@0.5']} -> "
        f"{best['zoo']['pe_family_coverage']['covered@0.5']} "
        f"/ {base_rep['pe_family_coverage']['families']}")
    log(f"[done] -> {OUT_CKPT}")


if __name__ == "__main__":
    main()