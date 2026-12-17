"""把 torch 新导出器产出的外部数据 ONNX 合并成单文件，并做一致性校验。"""

from __future__ import annotations

import json
import os

import numpy as np
import onnx
import onnxruntime as ort
import torch

HERE = os.path.dirname(os.path.abspath(__file__))
CK = os.path.join(HERE, "checkpoints")
SRC = os.path.join(CK, "availtr_v3.2_ultra.onnx")
DST = os.path.join(CK, "availtr_v3.2_ultra_single.onnx")


def main() -> None:
    m = onnx.load(SRC)  # 自动把 .data 读回内存
    onnx.save_model(m, DST, save_as_external_data=False)
    print(f"[fix] 单文件 {DST} ({os.path.getsize(DST) / 1024 ** 2:.2f} MB)")

    # 一致性：同一批样本，torch 与 onnxruntime 的分数差
    from features import FEATURE_DIM
    from model import AvailtrV31Ultra

    ck = torch.load(os.path.join(CK, "availtr_v3.2_ultra_best.pt"),
                    map_location="cpu", weights_only=False)
    cfg = ck["config"]
    net = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"],
                          mid=cfg["mid"], dropout=cfg["dropout"])
    net.load_state_dict(ck["model"])
    net.eval()

    feats = np.load(os.path.join(HERE, "cache_thezoo", "thezoo_X.f16.npy")).astype(np.float32)
    x = feats[:256]
    with torch.no_grad():
        t = torch.sigmoid(net(torch.from_numpy(x))).numpy()

    sess = ort.InferenceSession(DST, providers=["CPUExecutionProvider"])
    o = sess.run(None, {"features": x})[0].reshape(-1)

    diff = float(np.abs(t - o).max())
    print(f"[verify] torch vs onnx  max|Δ| = {diff:.3e}")
    print(f"[verify] onnx 输出样例 {o[:5]}")
    with open(os.path.join(HERE, "logs", "v32_onnx_verify.json"), "w", encoding="utf-8") as f:
        json.dump({"max_abs_diff": diff, "samples": o[:16].tolist(),
                   "input_dim": FEATURE_DIM}, f, indent=2)
    if diff > 1e-4:
        raise SystemExit("[verify] 差异过大，ONNX 不可用")


if __name__ == "__main__":
    main()