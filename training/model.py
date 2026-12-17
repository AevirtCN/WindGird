"""Availtr V3.1-Ultra 模型定义。

结构：四分支特征编码器 + 融合头。

    bytes   (512) ─┐
    context (155) ─┤ 每个分支  Linear -> LayerNorm -> GELU -> Dropout
    struct  (323) ─┤ 各自压到 width 维
    impexp  (547) ─┘
                     ↓ concat (4*width)
            Linear -> LN -> GELU -> Dropout
            Linear -> LN -> GELU -> Dropout
            Linear -> 1 logit

为什么按特征族分支而不是直接一个 MLP：
字节分布、字符串统计、PE 结构、导入表的统计性质差异极大（前者是分布，
后者是稀疏计数/位图）。分支各自先做一层线性投影再融合，收敛更快，
也更容易在小算力 CPU 上训到稳定 AUC。
"""

from __future__ import annotations

import torch
import torch.nn as nn

from features import BYTES_RANGE, CONTEXT_RANGE, IMPEXP_RANGE, STRUCT_RANGE


def _span(rng: tuple[int, int]) -> int:
    return rng[1] - rng[0]


class _Branch(nn.Module):
    def __init__(self, in_dim: int, width: int, dropout: float):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, width),
            nn.LayerNorm(width),
            nn.GELU(),
            nn.Dropout(dropout),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


class AvailtrV31Ultra(nn.Module):
    def __init__(
        self,
        width: int = 256,
        hidden: int = 1024,
        mid: int = 512,
        dropout: float = 0.15,
    ):
        super().__init__()
        self.byte_enc = _Branch(_span(BYTES_RANGE), width, dropout)
        self.ctx_enc = _Branch(_span(CONTEXT_RANGE), width, dropout)
        self.struct_enc = _Branch(_span(STRUCT_RANGE), width, dropout)
        self.imp_enc = _Branch(_span(IMPEXP_RANGE), width, dropout)

        self.fusion = nn.Sequential(
            nn.Linear(width * 4, hidden),
            nn.LayerNorm(hidden),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden, mid),
            nn.LayerNorm(mid),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(mid, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        a = self.byte_enc(x[:, BYTES_RANGE[0]:BYTES_RANGE[1]])
        b = self.ctx_enc(x[:, CONTEXT_RANGE[0]:CONTEXT_RANGE[1]])
        c = self.struct_enc(x[:, STRUCT_RANGE[0]:STRUCT_RANGE[1]])
        d = self.imp_enc(x[:, IMPEXP_RANGE[0]:IMPEXP_RANGE[1]])
        return self.fusion(torch.cat([a, b, c, d], dim=1)).squeeze(1)


def build_model(**kwargs) -> AvailtrV31Ultra:
    return AvailtrV31Ultra(**kwargs)


def count_params(model: nn.Module) -> int:
    return sum(p.numel() for p in model.parameters())
