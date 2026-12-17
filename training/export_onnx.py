"""把训练好的 Availtr V3.1-Ultra 导出为 ONNX，供 C# / onnxruntime 推理。

用法：
    python export_onnx.py
    python export_onnx.py --ckpt checkpoints/availtr_v3.1_ultra_best.pt

产物：checkpoints/availtr_v3.1_ultra.onnx
输入：float32 [batch, 1537]
输出：float32 [batch, 1]，已过 sigmoid，直接是恶意概率
"""

from __future__ import annotations

import argparse
import os

import torch

from features import FEATURE_DIM
from model import AvailtrV31Ultra

HERE = os.path.dirname(os.path.abspath(__file__))


class _ExportWrapper(torch.nn.Module):
    def __init__(self, model: AvailtrV31Ultra):
        super().__init__()
        self.model = model

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return torch.sigmoid(self.model(x)).unsqueeze(1)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ckpt", default=os.path.join(HERE, "checkpoints", "availtr_v3.1_ultra_best.pt"))
    ap.add_argument("--out", default=os.path.join(HERE, "checkpoints", "availtr_v3.1_ultra.onnx"))
    args = ap.parse_args()

    ck = torch.load(args.ckpt, map_location="cpu", weights_only=False)
    cfg = ck["config"]
    model = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"], mid=cfg["mid"])
    model.load_state_dict(ck["model"])
    model.eval()

    wrapper = _ExportWrapper(model).eval()
    dummy = torch.zeros(2, FEATURE_DIM, dtype=torch.float32)

    torch.onnx.export(
        wrapper,
        dummy,
        args.out,
        input_names=["features"],
        output_names=["score"],
        dynamic_axes={"features": {0: "batch"}, "score": {0: "batch"}},
        opset_version=17,
        do_constant_folding=True,
    )
    size_mb = os.path.getsize(args.out) / 1024 ** 2
    print(f"[onnx] exported {args.out} ({size_mb:.1f} MB)")
    print(f"[onnx] input float32[batch,{FEATURE_DIM}] -> output float32[batch,1] (sigmoid)")


if __name__ == "__main__":
    main()
