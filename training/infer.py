"""对单条 JSONL 记录打分，用于训练后自测与前后端联调。

用法：
    python infer.py --line "C:\path\sample.jsonl"        # 文件里第一行
    python infer.py --json sample.json                   # 整个 JSON 对象
    python infer.py --jsonl batch.jsonl --limit 100      # 批量打分

输出：恶意概率、按生产阈值判定的 verdict、SHA-256（如果有）。
"""

from __future__ import annotations

import argparse
import json
import os

import numpy as np
import torch

import features as F
from model import AvailtrV31Ultra

HERE = os.path.dirname(os.path.abspath(__file__))


def load_model(ckpt: str):
    ck = torch.load(ckpt, map_location="cpu", weights_only=False)
    cfg = ck["config"]
    m = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"], mid=cfg["mid"])
    m.load_state_dict(ck["model"])
    m.eval()
    return m


def score(model, records: list[dict]) -> np.ndarray:
    x = np.stack([F.featurize(r) for r in records]).astype(np.float32)
    with torch.no_grad():
        return torch.sigmoid(model(torch.from_numpy(x))).numpy()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ckpt", default=os.path.join(HERE, "checkpoints", "availtr_v3.1_ultra_best.pt"))
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--line", help="JSONL 文件路径，取第一行")
    ap.add_argument("--json", help="单个 JSON 文件路径")
    ap.add_argument("--jsonl", help="批量 JSONL 文件路径")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    model = load_model(args.ckpt)

    records: list[dict] = []
    if args.line:
        with open(args.line, "r", encoding="utf-8", errors="replace") as f:
            records.append(json.loads(f.readline()))
    elif args.json:
        with open(args.json, "r", encoding="utf-8", errors="replace") as f:
            records.append(json.load(f))
    elif args.jsonl:
        with open(args.jsonl, "r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if args.limit and i >= args.limit:
                    break
                records.append(json.loads(line))
    else:
        ap.error("需要 --line / --json / --jsonl 之一")

    scores = score(model, records)
    for rec, s in zip(records, scores):
        verdict = "malicious" if s >= args.threshold else "clean"
        print(
            f"score={float(s):.6f} verdict={verdict:9s} "
            f"label={rec.get('label')} sha256={str(rec.get('sha256'))[:16]}…"
        )
    if len(scores) > 1:
        print(f"\nn={len(scores)} mean={scores.mean():.4f} "
              f"malicious_rate={float((scores >= args.threshold).mean()):.2%}")


if __name__ == "__main__":
    main()
