"""把 Win64_train 的 52 个 JSONL 向量化成 float16 memmap 缓存。

输出（training/cache/）：
    features.f16    shape (N, 1537) float16  —— 约 3.2 GB
    labels.u8       shape (N,)      uint8    —— 0/1
    meta.json       每个源文件的行数、正样本数、总行数

为什么先缓存：
    26 GB JSON 每 epoch 重新解析，在 4 核 CPU 上光 json.loads 就要十几分钟；
    向量化一次后每个 epoch 只读 3.2 GB，训练吞吐提升一个数量级。

用法：
    python build_dataset.py --workers 4
"""

from __future__ import annotations

import argparse
import json
import os
import time
from multiprocessing import Pool

import numpy as np

from features import FEATURE_DIM

ROOT = r"C:\Users\yuanshi8862\Downloads\Win64_train"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cache")
SHARDS = os.path.join(OUT, "shards")


def process_file(path: str) -> dict:
    """单个 JSONL -> 一个 shard（.npy），返回统计信息。"""
    import features as F

    t0 = time.time()
    feats: list[np.ndarray] = []
    labels: list[int] = []
    bad = 0

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            try:
                feats.append(F.featurize(rec))
            except Exception:
                bad += 1
                continue
            labels.append(1 if int(rec.get("label") or 0) == 1 else 0)

    if not feats:
        return {"file": os.path.basename(path), "rows": 0, "pos": 0, "bad": bad}

    arr = np.asarray(feats, dtype=np.float16)
    lab = np.asarray(labels, dtype=np.uint8)
    name = os.path.splitext(os.path.basename(path))[0]
    np.save(os.path.join(SHARDS, name + ".feat.npy"), arr)
    np.save(os.path.join(SHARDS, name + ".lab.npy"), lab)

    return {
        "file": os.path.basename(path),
        "shard": name,
        "rows": int(arr.shape[0]),
        "pos": int(lab.sum()),
        "bad": bad,
        "sec": round(time.time() - t0, 1),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--root", default=ROOT)
    ap.add_argument("--limit", type=int, default=0, help="只处理前 N 个文件（调试用）")
    args = ap.parse_args()

    os.makedirs(SHARDS, exist_ok=True)

    files = sorted(
        os.path.join(args.root, f)
        for f in os.listdir(args.root)
        if f.endswith(".jsonl")
    )
    if args.limit:
        files = files[: args.limit]

    print(f"[build] files={len(files)} dim={FEATURE_DIM} workers={args.workers}", flush=True)
    total_bytes = sum(os.path.getsize(f) for f in files)
    print(f"[build] source size = {total_bytes / 1024 ** 3:.2f} GB", flush=True)

    t0 = time.time()
    results: list[dict] = []
    with Pool(processes=args.workers) as pool:
        for i, res in enumerate(pool.imap_unordered(process_file, files), 1):
            results.append(res)
            print(
                f"[build] {i}/{len(files)} {res['file']} rows={res['rows']} "
                f"pos={res['pos']} bad={res['bad']} {res.get('sec', 0)}s "
                f"elapsed={time.time() - t0:.0f}s",
                flush=True,
            )

    # 丢掉空 shard，按文件名排序保证时间顺序（验证集取最后四周）
    results = sorted([r for r in results if r.get("rows", 0) > 0], key=lambda r: r["file"])
    n_total = sum(r["rows"] for r in results)

    feat_path = os.path.join(OUT, "features.f16")
    lab_path = os.path.join(OUT, "labels.u8")
    fm = np.lib.format.open_memmap(feat_path, mode="w+", dtype=np.float16, shape=(n_total, FEATURE_DIM))
    lm = np.lib.format.open_memmap(lab_path, mode="w+", dtype=np.uint8, shape=(n_total,))

    offset = 0
    for r in results:
        shard_feat = np.load(os.path.join(SHARDS, r["shard"] + ".feat.npy"))
        shard_lab = np.load(os.path.join(SHARDS, r["shard"] + ".lab.npy"))
        n = shard_feat.shape[0]
        fm[offset:offset + n] = shard_feat
        lm[offset:offset + n] = shard_lab
        r["offset"] = offset
        offset += n
        os.remove(os.path.join(SHARDS, r["shard"] + ".feat.npy"))
        os.remove(os.path.join(SHARDS, r["shard"] + ".lab.npy"))

    fm.flush()
    lm.flush()
    del fm, lm

    meta = {
        "dim": FEATURE_DIM,
        "total": int(n_total),
        "positive": int(sum(r["pos"] for r in results)),
        "files": results,
        "built_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    with open(os.path.join(OUT, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)

    print(f"[build] done total={n_total} pos={meta['positive']} "
          f"({meta['positive'] / max(1, n_total):.1%}) in {time.time() - t0:.0f}s", flush=True)
    print(f"[build] cache = {feat_path}", flush=True)


if __name__ == "__main__":
    main()
