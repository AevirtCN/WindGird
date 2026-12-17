"""训练收尾清理：删掉 26 GB 源数据与 3 GB 缓存，只保留权重与指标。

安全闸门（缺一不可，否则拒绝执行）：
    1. checkpoints/availtr_v3.1_ultra_best.pt 存在
    2. logs/eval_summary.json 存在
    3. checkpoints/availtr_v3.1_ultra.onnx 存在（已经导出，C# 侧可复现推理）
    4. 上述文件的 mtime 晚于 cache/meta.json 的构建时间

用法：
    python cleanup.py --dry-run     # 只打印将删除什么、能回收多少空间
    python cleanup.py --yes         # 真正删除（数据不可恢复）
    python cleanup.py --yes --keep-cache   # 保留 cache，只删源 JSONL

注意：--yes 会永久删除 C:\\Users\\yuanshi8862\\Downloads\\Win64_train 下的 52 个 JSONL。
      删了就没了，除非重新下载。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "cache")
CKPT = os.path.join(HERE, "checkpoints")
LOGS = os.path.join(HERE, "logs")
DATASET = r"C:\Users\yuanshi8862\Downloads\Win64_train"

BEST = os.path.join(CKPT, "availtr_v3.1_ultra_best.pt")
ONNX = os.path.join(CKPT, "availtr_v3.1_ultra.onnx")
EVAL = os.path.join(LOGS, "eval_summary.json")
META = os.path.join(CACHE, "meta.json")


def dir_size(path: str) -> int:
    total = 0
    if not os.path.isdir(path):
        return 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def gate() -> tuple[bool, list[str]]:
    problems = []
    for p, label in ((BEST, "最佳权重"), (ONNX, "ONNX 导出"), (EVAL, "评估报告")):
        if not os.path.exists(p):
            problems.append(f"缺少{label}: {p}")
    if problems:
        return False, problems
    if os.path.exists(META):
        meta_t = os.path.getmtime(META)
        newest_art = max(os.path.getmtime(p) for p in (BEST, ONNX, EVAL))
        if newest_art < meta_t:
            problems.append("权重/报告早于缓存构建时间，可能不是本次训练产物")
    # 指标必须像样，避免把一次失败的训练当成完成
    try:
        with open(EVAL, "r", encoding="utf-8") as f:
            ev = json.load(f)
        auc = ev.get("metrics", {}).get("auc", 0)
        if auc < 0.9:
            problems.append(f"验证集 AUC={auc:.4f} < 0.90，训练结果不可用，不建议删数据")
    except Exception as e:  # noqa: BLE001
        problems.append(f"评估报告无法解析: {e}")
    return (len(problems) == 0), problems


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--yes", action="store_true", help="确认永久删除")
    ap.add_argument("--dry-run", action="store_true", help="只统计，不删除")
    ap.add_argument("--keep-cache", action="store_true", help="保留向量化缓存")
    args = ap.parse_args()

    ds_size = dir_size(DATASET)
    cache_size = dir_size(CACHE)
    print(f"[scan] 数据集 {DATASET} = {ds_size / 1024 ** 3:.2f} GB")
    print(f"[scan] 缓存   {CACHE} = {cache_size / 1024 ** 3:.2f} GB")
    print(f"[scan] 预计可回收 {(ds_size + (0 if args.keep_cache else cache_size)) / 1024 ** 3:.2f} GB")

    ok, problems = gate()
    if not ok:
        print("\n[拒绝] 收尾条件不满足：")
        for p in problems:
            print("  -", p)
        print("\n先完成训练、评估、ONNX 导出，再来删数据。")
        return

    if args.dry_run:
        print("\n[dry-run] 条件满足，可安全删除（未执行）")
        return

    if not args.yes:
        print("\n[未执行] 加 --yes 才会真正删除。这是不可恢复操作。")
        return

    removed = 0
    jsonl = [os.path.join(DATASET, f) for f in os.listdir(DATASET) if f.endswith(".jsonl")]
    print(f"\n[del] 删除 {len(jsonl)} 个 JSONL …")
    for p in jsonl:
        try:
            removed += os.path.getsize(p)
            os.remove(p)
        except OSError as e:
            print("  !", p, e)
    if not args.keep_cache and os.path.isdir(CACHE):
        for name in os.listdir(CACHE):
            p = os.path.join(CACHE, name)
            try:
                removed += dir_size(p) if os.path.isdir(p) else os.path.getsize(p)
                if os.path.isdir(p):
                    shutil.rmtree(p)
                else:
                    os.remove(p)
            except OSError as e:
                print("  !", p, e)

    print(f"[done] 已回收 {removed / 1024 ** 3:.2f} GB")
    free = shutil.disk_usage("C:\\").free / 1024 ** 3
    print(f"[done] C 盘剩余 {free:.2f} GB")
    print(f"[keep] 权重与报告仍在 {CKPT} / {LOGS}")


if __name__ == "__main__":
    main()
