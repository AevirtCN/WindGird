# Availtr V3.1-Ultra（WindGird 检测模型）

用 PyTorch 在 `C:\Users\yuanshi8862\Downloads\Win64_train` 的 52 个周级 JSONL（26.2 GB / 104 万样本）上训练的二分类 PE 恶意软件检测模型。

## 数据事实（已实测）

| 项目 | 值 |
| --- | --- |
| 文件数 | 52 个 `*.jsonl`，2023-09-24 ~ 2024-09-21 每周一个 |
| 总量 | 26.20 GB，每周固定 20,000 条，**合计 1,040,000 条** |
| 标签 | `label` 0/1，抽样约 58% / 42% |
| 特征源 | PE 静态特征：`histogram`、`byteentropy`、`general`、`strings`、`header`(coff/optional/dos)、`section`、`imports`、`exports`、`datadirectories`、`richheader`、`authenticode` |

**刻意不使用** `behavior` / `ttps` / `mbc` / `caps`：这些是动态沙箱产物，线上扫描时没有，读进来会造成离线指标虚高（label leakage）。

## 向量化方案（`features.py`）

不训练词表，全部用 crc32 哈希分桶，进程间结果稳定。固定 1537 维：

| 片段 | 维度 | 内容 |
| --- | --- | --- |
| hist | 256 | 字节值直方图，按总和归一 |
| byteent | 256 | 字节熵直方图，按总和归一 |
| general | 7 | size(log)、entropy、is_pe、start_bytes |
| strings | 100 | 字符串数、平均长度、96 维可打印字符分布、总长度、熵 |
| keywords | 48 | 32 个关键词计数哈希（无词表） |
| header | 91 | COFF 25 + 可选头 49 + DOS 头 17 |
| sections | 172 | 前 8 个节区（比例/熵/属性位/名称哈希）+ overlay + 入口点 |
| datadirs | 19 | 17 个数据目录大小 + 重定位标志 |
| rich | 33 | Rich Header 长度 + 键值对哈希 |
| auth | 8 | 证书数量、自签名、无 countersigner 等 |
| impexp | 547 | DLL 名 48 桶 + 函数名 448 桶 + 计数 + 导出名 48 桶 |

## 模型（`model.py`）

四分支编码器 + 融合头，**1,974,529 参数**：

```
bytes(512) ─┐
context(155)─┤ Linear→LayerNorm→GELU→Dropout → 各 256 维
struct(323) ─┤
impexp(547) ─┘
        ↓ concat 1024
1024 → 1024 → 512 → 1 logit
```

分支的理由：字节分布是概率分布、导入表是稀疏计数、PE 头是低维结构量，先各自投影再融合比单塔 MLP 收敛快。

## 训练配置

- 数据：`train` = 前 48 周（96 万），`val` = 最后 4 周（8 万），按时间切分，不做随机泄漏
- 损失：`BCEWithLogitsLoss`；优化器 `AdamW`，lr 2e-3，wd 1e-4，warmup 500 步 + cosine
- batch 1024，梯度裁剪 1.0，FP32（CPU 无 AMP 收益）
- 指标：AUC / Acc / P / R / F1 / **TPR@FPR=1e-3**（杀软最关心）

## 实测性能（这台机器）

| 阶段 | 实测 |
| --- | --- |
| 向量化 | 970 条/秒/核；4 进程全量约 5~15 分钟 |
| 训练 | 1024 batch ≈ 0.30 s，约 3,475 样本/秒，**≈ 5 分钟/epoch** |
| 硬件 | Xeon E3-1230 V2（4C/8T）、8 GB RAM、无可用 GPU（GeForce G100 算力不足） |

## 目录结构

```
training/
├── features.py          # 1537 维向量化
├── build_dataset.py     # JSONL -> cache/features.f16 (3.2 GB memmap)
├── model.py             # AvailtrV31Ultra
├── train.py             # 训练 / 续训 / 指标 / checkpoint
├── evaluate.py          # 验证集评估 + 生产阈值
├── quantize.py          # 动态 int8 量化 + 精度/速度对比
├── export_onnx.py       # 导出 ONNX 给 C# 用
├── infer.py             # 单条/批量打分
├── cleanup.py           # 训练完成后删数据集（带安全闸门）
├── smoke_test.py        # 冒烟测试
├── cache/               # 向量缓存（训练用）
├── checkpoints/         # 权重
└── logs/                # 训练曲线、评估结果
```

## 完整流程

```powershell
cd C:\Users\yuanshi8862\Desktop\WindGird\training

python build_dataset.py --workers 4     # 1) 向量化（约 10 分钟，产出 3.2 GB 缓存）
python train.py --epochs 6              # 2) 训练（约 30 分钟）
python evaluate.py                      # 3) 评估 + 阈值建议
python export_onnx.py                   # 4) 导出 ONNX（C# 用）
python quantize.py                      # 5) int8 量化（体积约 1/4）

python cleanup.py --dry-run             # 6) 检查能否安全删数据
python cleanup.py --yes                 #    真正删除 26 GB 源 JSONL + 3.2 GB 缓存
```

`train.py --resume` 从 `checkpoints/last.pt` 续训；`--limit-batches 20` 做 20 个 batch 的冒烟。

## 与 WindGird 客户端对接

`export_onnx.py` 产出 `checkpoints/availtr_v3.1_ultra.onnx`：

- 输入 `float32[batch, 1537]`，名称 `features`
- 输出 `float32[batch, 1]`，名称 `score`，**已过 sigmoid**，直接是恶意概率
- C# 侧用 `Microsoft.ML.OnnxRuntime` 加载；向量化逻辑需按 `features.py` 一比一移植（crc32 分桶、log1p 归一），否则分数会失真

阈值建议来自 `evaluate.py` 的 `operating_point.threshold`（FPR=1e-3 处），不要硬编码 0.5。

## 环境备注

这台机器没装 VC++ 运行库，`torch` 导入时 `c10.dll`/`shm.dll` 会报 `WinError 126`。
本次是从 `VC_redist.x64.exe` 内部 CAB 中提取 amd64 DLL，连同 `WinSxS` 里的
`api-ms-win-crt-*.dll` 一起放进 `site-packages\torch\lib\` 解决的。
重装 Python 或 torch 后需要再做一次。
