"""Availtr V3.2-Ultra 增量训练 v2（良性老 PE 对抗 + 编码器冻结）。

背景：第一版 train_v32.py 只用 theZoo 恶意样本 + 原语料锚点，cache 验证集
AUC 反而微涨，但拿本机系统 PE 一测 FPR@0.5 从 7.9% 飙到 82.9%——theZoo 全是
2000~2015 年的老 PE，模型学成了「老 PE = 恶意」，把 Defrag.exe 都判死。

本版对策：
  1) 负样本加入本机真实良性 PE（System32 / SysWOW64），迫使其靠内容而不是
     年代学「恶意」；
  2) 冻结四个分支编码器和 fusion 第一层，只调融合头后半段 + 输出层；
  3) theZoo 占比可控（--zoo），每轮同时看 cache AUC、theZoo 检出、留出良性
     误报率，三项达标才保存。

用法：
    python train_v32b.py                          # 默认 64/72, 2 epoch, lr 8e-5
    python train_v32b.py --zoo 128 --syspe 96 --epochs 3 --lr 1e-4 --tag aggr
产物：
    checkpoints/availtr_v3.2_ultra_best.pt（或 --out 指定）
    logs/v32b_<tag>.log / logs/v32b_<tag>_eval.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import pickle
import random
import zlib
import sys
import time

import numpy as np
import torch
import torch.nn as nn

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from features import FEATURE_DIM, OFFSETS
from model import AvailtrV31Ultra, count_params
from train import MemmapData, evaluate

CACHE = os.path.join(HERE, "cache")
CKPT = os.path.join(HERE, "checkpoints")
LOGS = os.path.join(HERE, "logs")
ZOO = os.path.join(HERE, "cache_thezoo")

BASE_CKPT = os.path.join(CKPT, "availtr_v3.1_ultra_best.pt")
SYSPE_X = os.path.join(ZOO, "syspe_X.f16.npy")
SYSPE_META = os.path.join(ZOO, "syspe_meta.pkl")

_logfh = None


def log(msg: str) -> None:
    global _logfh
    print(msg, flush=True)
    if _logfh is not None:
        _logfh.write(msg + "\n")
        _logfh.flush()


SCAN_DIRS = [r"C:\Windows\System32", r"C:\Windows\SysWOW64"]
EXTS = {".exe", ".dll", ".sys", ".cpl", ".ocx", ".scr"}


def collect_sys_pe(per_dir: int = 400) -> list[str]:
    rng = random.Random(4242)
    out, seen = [], set()
    for d in SCAN_DIRS:
        if not os.path.isdir(d):
            continue
        cand = []
        for fn in os.listdir(d):
            if os.path.splitext(fn)[1].lower() not in EXTS:
                continue
            p = os.path.join(d, fn)
            try:
                if 4 * 1024 <= os.path.getsize(p) <= 30 * 1024 * 1024:
                    cand.append(p)
            except OSError:
                continue
        rng.shuffle(cand)
        take = 0
        for p in cand:
            key = os.path.basename(p).lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(p)
            take += 1
            if take >= per_dir:
                break
        log(f"[sys] {d}: 取 {take}")
    return out


def build_sys_pe() -> tuple[np.ndarray, list[str]]:
    if os.path.exists(SYSPE_X) and os.path.exists(SYSPE_META):
        x = np.load(SYSPE_X)
        with open(SYSPE_META, "rb") as f:
            paths = pickle.load(f)["paths"]
        if len(paths) == len(x):
            log(f"[sys] 复用缓存 {x.shape}")
            return x, paths

    from extract_ember import features_of
    paths = collect_sys_pe(400)
    log(f"[sys] 待提特征 {len(paths)} 个良性 PE")
    X, ok = [], []
    t0 = time.time()
    for i, p in enumerate(paths, 1):
        try:
            v = features_of(p)
            if v is None:
                continue
            X.append(np.nan_to_num(v, nan=0.0, posinf=0.0, neginf=0.0).astype(np.float16))
            ok.append(p)
        except Exception:
            continue
        if i % 50 == 0:
            log(f"[sys] {i}/{len(paths)} ok={len(X)} {time.time() - t0:.0f}s")
    X = np.stack(X)
    np.save(SYSPE_X, X)
    with open(SYSPE_META, "wb") as f:
        pickle.dump({"paths": ok}, f, protocol=5)
    log(f"[sys] 完成 {X.shape}")
    return X, ok


@torch.no_grad()
def score_np(model, x: np.ndarray, batch: int = 4096) -> np.ndarray:
    model.eval()
    out = np.empty(len(x), dtype=np.float32)
    for s in range(0, len(x), batch):
        part = torch.from_numpy(np.asarray(x[s:s + batch], dtype=np.float32))
        out[s:s + len(part)] = torch.sigmoid(model(part)).numpy()
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--zoo", type=int, default=64)
    ap.add_argument("--syspe", type=int, default=72)
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--steps", type=int, default=150)
    ap.add_argument("--lr", type=float, default=8e-5)
    ap.add_argument("--tag", default="b")
    ap.add_argument("--out", default=os.path.join(CKPT, "availtr_v3.2_ultra_best.pt"))
    ap.add_argument("--seed", type=int, default=20261214)
    args = ap.parse_args()

    global _logfh
    os.makedirs(LOGS, exist_ok=True)
    _logfh = open(os.path.join(LOGS, f"v32b_{args.tag}.log"), "w", encoding="utf-8")

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    torch.set_num_threads(min(12, os.cpu_count() or 4))
    rng = np.random.default_rng(args.seed)

    with open(os.path.join(CACHE, "meta.json"), "r", encoding="utf-8") as f:
        meta = json.load(f)
    data = MemmapData(os.path.join(CACHE, "features.f16"),
                      os.path.join(CACHE, "labels.u8"), FEATURE_DIM)
    val_start = meta["files"][-4]["offset"]
    log(f"[data] cache n={data.n} val_start={val_start}")

    ck = torch.load(BASE_CKPT, map_location="cpu", weights_only=False)
    cfg = ck["config"]
    model = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"],
                            mid=cfg["mid"], dropout=cfg["dropout"])
    model.load_state_dict(ck["model"])
    model.eval()
    log(f"[base] V3.1 params={count_params(model):,}")

    zx = np.load(os.path.join(ZOO, "thezoo_X.f16.npy"))
    with open(os.path.join(ZOO, "thezoo_meta.pkl"), "rb") as f:
        zmeta = pickle.load(f)
    zfam = np.array(zmeta["families"])
    zpe = zx[:, OFFSETS["general"] + 2].astype(np.float32) > 0.5
    zpe_x = zx[zpe].astype(np.float32)
    zfam_pe = zfam[zpe]

    sx, spaths = build_sys_pe()
    names = [os.path.basename(p).lower() for p in spaths]
    held = np.array([(zlib.crc32(n.encode()) & 0xFFFF) % 5 == 0 for n in names])
    tr_sys_x = sx[~held].astype(np.float32)
    ho_sys_x = sx[held].astype(np.float32)
    log(f"[sys] 训练用 {len(tr_sys_x)}，留出评估 {len(ho_sys_x)}")

    val_idx = np.arange(val_start, data.n, dtype=np.int64)
    base_val, _ = evaluate(model, data, val_idx)
    base_zoo = score_np(model, zpe_x)
    base_ho = score_np(model, ho_sys_x)
    base = {
        "val_auc": base_val["auc"],
        "zoo_tpr": float((base_zoo >= 0.5).mean()),
        "zoo_mean": float(base_zoo.mean()),
        "fp_rate": float((base_ho >= 0.5).mean()),
    }
    log(f"[base] val_auc={base['val_auc']:.5f} zoo_tpr={base['zoo_tpr']:.4f} "
        f"良性误报 {base['fp_rate'] * 100:.1f}% (n={len(ho_sys_x)})")

    frozen = 0
    for name, p in model.named_parameters():
        if name.startswith(("byte_enc", "ctx_enc", "struct_enc", "imp_enc", "fusion.0")):
            p.requires_grad = False
            frozen += p.numel()
    trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
    log(f"[model] 冻结 {frozen:,}，可训练 {trainable:,}")

    anchor = np.sort(rng.choice(np.arange(0, val_start), min(160_000, val_start), replace=False))
    log(f"[data] anchor={len(anchor)}")

    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad],
                            lr=args.lr, weight_decay=1e-4)
    total = args.epochs * args.steps
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: 0.5 * (1 + math.cos(math.pi * min(1.0, s / max(1, total)))))

    n_anchor = 1024 - args.zoo - args.syspe
    n_pos = n_anchor * 0.5 + args.zoo
    n_neg = n_anchor * 0.5 + args.syspe
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([n_neg / n_pos]))
    log(f"[train] tag={args.tag} anchor={n_anchor} zoo={args.zoo} syspe={args.syspe} "
        f"epochs={args.epochs} lr={args.lr} pos_weight={n_neg / n_pos:.3f}")

    best = {"score": -1e9, "epoch": -1}
    hist = []

    for ep in range(1, args.epochs + 1):
        model.train()
        run, t0 = 0.0, time.time()
        for step in range(1, args.steps + 1):
            ia = rng.choice(anchor, n_anchor, replace=False)
            iz = rng.choice(len(zpe_x), args.zoo, replace=False)
            isys = rng.choice(len(tr_sys_x), args.syspe, replace=False)
            xa, ya = data.batch(ia)
            x = torch.cat([xa, torch.from_numpy(zpe_x[iz]),
                           torch.from_numpy(tr_sys_x[isys])], dim=0)
            y = torch.cat([ya, torch.ones(args.zoo), torch.zeros(args.syspe)], dim=0)

            opt.zero_grad(set_to_none=True)
            loss = loss_fn(model(x), y)
            loss.backward()
            torch.nn.utils.clip_grad_norm_([p for p in model.parameters() if p.requires_grad], 1.0)
            opt.step()
            sched.step()
            run += loss.item()
            if step % 25 == 0:
                log(f"[train] ep{ep} {step}/{args.steps} loss={run / 25:.4f} "
                    f"lr={sched.get_last_lr()[0]:.2e} {time.time() - t0:.0f}s")
                run = 0.0

        m, _ = evaluate(model, data, val_idx)
        zs = score_np(model, zpe_x)
        hs = score_np(model, ho_sys_x)
        fam_cov = len({f for f, s in zip(zfam_pe, zs) if s >= 0.5})
        cur = {
            "val_auc": m["auc"], "zoo_tpr": float((zs >= 0.5).mean()),
            "zoo_mean": float(zs.mean()), "fp_rate": float((hs >= 0.5).mean()),
            "fam_cov": int(fam_cov),
        }
        log(f"[eval] ep{ep} val_auc={m['auc']:.5f} (base {base['val_auc']:.5f}) "
            f"zoo_tpr={cur['zoo_tpr']:.4f} (base {base['zoo_tpr']:.4f}) "
            f"家族覆盖={cur['fam_cov']}/166 良性误报={cur['fp_rate'] * 100:.1f}% "
            f"(base {base['fp_rate'] * 100:.1f}%)")
        hist.append({"epoch": ep, **cur})

        auc_ok = cur["val_auc"] >= base["val_auc"] - 1e-3
        fp_ok = cur["fp_rate"] <= max(base["fp_rate"] * 1.5, 0.12)
        score = cur["zoo_tpr"] * 10.0 - cur["fp_rate"]
        if auc_ok and fp_ok and score > best["score"]:
            best = {"score": score, "epoch": ep}
            torch.save({
                "model": model.state_dict(),
                "config": cfg,
                "epoch": ep,
                "metrics": m,
                "base_metrics": base_val,
                "zoo": {"tpr@0.5": cur["zoo_tpr"], "mean": cur["zoo_mean"],
                        "n": int(len(zpe_x)), "fam_cov": cur["fam_cov"]},
                "benign_pe": {"n": int(len(ho_sys_x)), "fp_rate": cur["fp_rate"]},
                "lineage": "v3.1_ultra_best + theZoo(881 PE) + Windows 良性 PE 对抗",
                "train": {"epochs": args.epochs, "steps": args.steps,
                          "zoo": args.zoo, "syspe": args.syspe, "anchor": n_anchor,
                          "lr": args.lr, "frozen": "branches+fusion.0", "tag": args.tag},
            }, args.out)
            log(f"[ckpt] 保存 {args.out} ep{ep} score={score:+.4f}")
        elif not (auc_ok and fp_ok):
            log(f"[skip] ep{ep} 未达门槛 auc_ok={auc_ok} fp_ok={fp_ok}")

    with open(os.path.join(LOGS, f"v32b_{args.tag}_eval.json"), "w", encoding="utf-8") as f:
        json.dump({"base": base, "history": hist, "best_epoch": best["epoch"],
                   "args": vars(args)}, f, ensure_ascii=False, indent=2)

    log("=" * 68)
    if best["epoch"] < 0:
        log("[warn] 没有 epoch 达标，未保存")
    else:
        b = hist[best["epoch"] - 1]
        log(f"[done] ep{best['epoch']} val_auc={b['val_auc']:.5f} "
            f"zoo_tpr={b['zoo_tpr']:.4f} 家族覆盖={b['fam_cov']}/166 "
            f"良性误报={b['fp_rate'] * 100:.1f}%")


if __name__ == "__main__":
    main()