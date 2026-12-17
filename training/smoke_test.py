"""开工前的冒烟测试：验证特征维度、向量化速度、模型前反向吞吐。

用法：
    python smoke_test.py
输出会直接给出「单文件向量化耗时」和「每 epoch 预估时间」，用来决定训练规模。
"""

from __future__ import annotations

import json
import os
import time

import numpy as np
import torch

import features as F
from model import AvailtrV31Ultra, count_params

ROOT = r"C:\Users\yuanshi8862\Downloads\Win64_train"


def main() -> None:
    t0 = time.time()
    path = os.path.join(ROOT, sorted(os.listdir(ROOT))[0])
    recs = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if len(recs) >= 2000:
                break
            recs.append(json.loads(line))

    t1 = time.time()
    arr = np.stack([F.featurize(r) for r in recs])
    dt = time.time() - t1
    print(f"[feat] n={len(recs)} dim={arr.shape[1]} time={dt:.2f}s "
          f"=> {len(recs) / dt:.0f} rec/s/core")
    print(f"[feat] 全量 1,040,000 条 ≈ {1_040_000 / (len(recs) / dt) / 60:.1f} 分钟（单核）")
    print(f"[feat] 4 进程 ≈ {1_040_000 / (len(recs) / dt) / 60 / 4:.1f} 分钟")
    print(f"[feat] value range [{arr.min():.3f}, {arr.max():.3f}] nan={np.isnan(arr).any()}")

    dim = F.FEATURE_DIM
    model = AvailtrV31Ultra()
    print(f"[model] params={count_params(model):,} input_dim={dim}")

    threads = min(8, os.cpu_count() or 4)
    torch.set_num_threads(threads)
    opt = torch.optim.AdamW(model.parameters(), lr=1e-3)
    loss_fn = torch.nn.BCEWithLogitsLoss()

    x = torch.randn(1024, dim)
    y = (torch.rand(1024) > 0.5).float()
    # warmup
    for _ in range(2):
        opt.zero_grad()
        loss_fn(model(x), y).backward()
        opt.step()

    t2 = time.time()
    steps = 5
    for _ in range(steps):
        opt.zero_grad()
        loss = loss_fn(model(x), y)
        loss.backward()
        opt.step()
    per_step = (time.time() - t2) / steps
    print(f"[perf] batch=1024 step={per_step:.3f}s => {1024 / per_step:.0f} smp/s")
    print(f"[perf] 每 epoch(1.04M) ≈ {1_040_000 / (1024 / per_step) / 60:.1f} 分钟")


if __name__ == "__main__":
    main()
