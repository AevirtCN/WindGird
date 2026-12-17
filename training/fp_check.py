"""老式/系统良性 PE 误报体检：V3.1 vs V3.2。

theZoo 全是 2000~2015 年的恶意样本，增量训练后模型对「老 PE」的整体恶意分
容易被抬高。这个脚本拿本机真实良性 PE（Windows 系统组件 + Program Files
下的老软件）当锚点，对比两版权重的误报率，避免出现「检测率 100%、但误杀
一切老程序」的假提升。

用法（training 目录下）：
    python fp_check.py                # 每目录抽 250 个
    python fp_check.py --per-dir 120  # 快速版

产物：logs/fp_check.json + 控制台报告
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import urllib.request

import numpy as np
import torch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

EXTRACT_URL = "https://aka.doubaocdn.com/s/gcwfAudVmq"
EXTRACT_PATH = os.path.join(HERE, "extract_ember.py")

SCAN_DIRS = [
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
]
EXTS = {".exe", ".dll", ".sys", ".cpl", ".ocx", ".scr"}
MIN_SZ, MAX_SZ = 4 * 1024, 30 * 1024 * 1024


def ensure_extractor() -> None:
    if os.path.exists(EXTRACT_PATH) and os.path.getsize(EXTRACT_PATH) > 4096:
        return
    print("[fp] 下载 extract_ember.py ...", flush=True)
    req = urllib.request.Request(EXTRACT_URL, headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(req, timeout=120) as r, open(EXTRACT_PATH, "wb") as f:
        f.write(r.read())
    print(f"[fp] 完成 {os.path.getsize(EXTRACT_PATH)} bytes", flush=True)


def collect(per_dir: int, seed: int = 20261214) -> list[str]:
    rng = random.Random(seed)
    out, seen = [], set()
    for d in SCAN_DIRS:
        if not os.path.isdir(d):
            continue
        cand = []
        try:
            for root, dirs, files in os.walk(d):
                if root.count(os.sep) - d.count(os.sep) > 2:
                    dirs[:] = []
                    continue
                for fn in files:
                    ext = os.path.splitext(fn)[1].lower()
                    if ext not in EXTS:
                        continue
                    p = os.path.join(root, fn)
                    try:
                        sz = os.path.getsize(p)
                    except OSError:
                        continue
                    if MIN_SZ <= sz <= MAX_SZ:
                        cand.append(p)
        except Exception as e:
            print(f"[fp] 扫描 {d} 失败：{e}", flush=True)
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
        print(f"[fp] {d}: 候选 {len(cand)}，取 {take}", flush=True)
    return out


@torch.no_grad()
def score(model, x: np.ndarray, batch: int = 4096) -> np.ndarray:
    model.eval()
    out = np.empty(len(x), dtype=np.float32)
    for s in range(0, len(x), batch):
        part = torch.from_numpy(np.asarray(x[s:s + batch], dtype=np.float32))
        out[s:s + len(part)] = torch.sigmoid(model(part)).numpy()
    return out


def load(path: str):
    from model import AvailtrV31Ultra
    ck = torch.load(path, map_location="cpu", weights_only=False)
    cfg = ck["config"]
    m = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"],
                        mid=cfg["mid"], dropout=cfg["dropout"])
    m.load_state_dict(ck["model"])
    return m.eval()


def stats(p: np.ndarray) -> dict:
    return {
        "n": int(len(p)),
        "mean": float(p.mean()),
        "median": float(np.median(p)),
        "p90": float(np.quantile(p, 0.90)),
        "p99": float(np.quantile(p, 0.99)),
        "fp@0.5": int((p >= 0.5).sum()),
        "fp@0.9": int((p >= 0.9).sum()),
        "fp@0.9941": int((p >= 0.9941).sum()),
        "fpr@0.5": float((p >= 0.5).mean()),
        "fpr@0.9941": float((p >= 0.9941).mean()),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-dir", type=int, default=250)
    args = ap.parse_args()

    ensure_extractor()
    from extract_ember import features_of

    paths = collect(args.per_dir)
    print(f"[fp] 共 {len(paths)} 个良性 PE，开始提特征", flush=True)

    X, names, ok_paths = [], [], []
    t0 = time.time()
    for i, p in enumerate(paths, 1):
        try:
            v = features_of(p)
            if v is None:
                continue
            X.append(np.nan_to_num(v, nan=0.0, posinf=0.0, neginf=0.0).astype(np.float32))
            names.append(os.path.basename(p))
            ok_paths.append(p)
        except Exception:
            continue
        if i % 20 == 0:
            print(f"[fp] {i}/{len(paths)} 有效 {len(X)} ({time.time() - t0:.0f}s)", flush=True)
            try:
                with open(os.path.join(HERE, "logs", "fp_progress.txt"), "w", encoding="utf-8") as pf:
                    pf.write(f"{i}/{len(paths)} ok={len(X)} {time.time() - t0:.0f}s\n")
            except OSError:
                pass

    X = np.stack(X)
    print(f"[fp] 特征就绪 {X.shape}", flush=True)

    v31 = load(os.path.join(HERE, "checkpoints", "availtr_v3.1_ultra_best.pt"))
    v32 = load(os.path.join(HERE, "checkpoints", "availtr_v3.2_ultra_best.pt"))
    p31, p32 = score(v31, X), score(v32, X)

    rep = {"n": len(X), "v3.1": stats(p31), "v3.2": stats(p32),
           "delta_fpr@0.5": float((p32 >= 0.5).mean() - (p31 >= 0.5).mean())}

    order = np.argsort(-p32)
    rep["worst_v32"] = [
        {"file": names[i], "p31": float(p31[i]), "p32": float(p32[i]), "path": ok_paths[i]}
        for i in order[:25]
    ]
    rep["new_fp"] = [
        {"file": names[i], "p31": float(p31[i]), "p32": float(p32[i])}
        for i in np.argsort(-(p32 - p31))[:25] if p32[i] >= 0.5
    ]

    os.makedirs(os.path.join(HERE, "logs"), exist_ok=True)
    with open(os.path.join(HERE, "logs", "fp_check.json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)

    print("=" * 68, flush=True)
    for k in ("v3.1", "v3.2"):
        s = rep[k]
        print(f"[{k}] n={s['n']} mean={s['mean']:.4f} p99={s['p99']:.4f} "
              f"FP@0.5={s['fp@0.5']} ({s['fpr@0.5'] * 100:.2f}%) "
              f"FP@0.9941={s['fp@0.9941']} ({s['fpr@0.9941'] * 100:.2f}%)", flush=True)
    print(f"[delta] FPR@0.5 {rep['delta_fpr@0.5'] * 100:+.2f} 个百分点", flush=True)
    print("最容易被 V3.2 误杀的系统文件：", flush=True)
    for w in rep["worst_v32"][:10]:
        print(f"  {w['p32']:.4f}  (V3.1 {w['p31']:.4f})  {w['file']}", flush=True)


if __name__ == "__main__":
    main()