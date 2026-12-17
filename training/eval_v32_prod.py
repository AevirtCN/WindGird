"""V3.2 商用验收：在 theZoo PE 与真实系统良性 PE 上做等误报率对比，并给出推荐阈值。

用法：python eval_v32_prod.py
输出：logs/v32_prod_eval.json + 控制台表
"""
import json
import os
import pickle
import zlib

import numpy as np
import onnxruntime as ort

BASE = os.path.dirname(os.path.abspath(__file__))
ZOO = os.path.join(BASE, "cache_thezoo")
CKPT = os.path.join(BASE, "checkpoints")
LOG = os.path.join(BASE, "logs")

# general 段特征偏移（与 features.py 一致）：+2 是 is_pe 标记
GENERAL_OFFSET = 0
try:
    from features import OFFSETS  # type: ignore
    GENERAL_OFFSET = OFFSETS["general"]
except Exception:
    GENERAL_OFFSET = 0


def load_zoo_pe():
    x = np.load(os.path.join(ZOO, "thezoo_X.f16.npy"))
    with open(os.path.join(ZOO, "thezoo_meta.pkl"), "rb") as f:
        meta = pickle.load(f)
    fam = np.array(meta["families"])
    paths = np.array(meta["paths"])
    mask = x[:, GENERAL_OFFSET + 2].astype(np.float32) > 0.5
    return x[mask].astype(np.float32), fam[mask], paths[mask]


def load_syspe():
    x = np.load(os.path.join(ZOO, "syspe_X.f16.npy"))
    with open(os.path.join(ZOO, "syspe_meta.pkl"), "rb") as f:
        paths = pickle.load(f)["paths"]
    return x.astype(np.float32), np.array(paths)


def score(model_path, x, batch=256):
    so = ort.SessionOptions()
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    so.intra_op_num_threads = max(1, os.cpu_count() // 2)
    sess = ort.InferenceSession(model_path, so, providers=["CPUExecutionProvider"])
    name = sess.get_inputs()[0].name
    out = []
    for i in range(0, len(x), batch):
        chunk = x[i:i + batch]
        r = sess.run(None, {name: chunk})
        out.append(np.asarray(r[0]).reshape(-1))
    return np.concatenate(out).astype(np.float64)


def roc_points(pos, neg):
    """返回 (阈值降序, TPR, FPR)。"""
    thr = np.unique(np.concatenate([pos, neg]))[::-1]
    tpr = np.array([(pos >= t).mean() for t in thr])
    fpr = np.array([(neg >= t).mean() for t in thr])
    return thr, tpr, fpr


def auc(pos, neg):
    """Mann-Whitney U。"""
    allv = np.concatenate([pos, neg])
    order = allv.argsort()
    ranks = np.empty(len(allv), dtype=np.float64)
    ranks[order] = np.arange(1, len(allv) + 1)
    # 平均秩处理并列
    for v in np.unique(allv):
        idx = np.where(allv == v)[0]
        if len(idx) > 1:
            ranks[idx] = ranks[idx].mean()
    r_pos = ranks[:len(pos)].sum()
    return (r_pos - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def at_fpr(pos, neg, target_fpr):
    """在 FPR 不超过 target 的前提下，取 TPR 最高的工作点（ROC 按阈值降序）。"""
    thr, tpr, fpr = roc_points(pos, neg)
    ok = np.where(fpr <= target_fpr)[0]
    if len(ok) == 0:
        return float("nan"), float("nan")
    i = ok[-1]
    return float(thr[i]), float(tpr[i])


def main():
    os.makedirs(LOG, exist_ok=True)
    zx, zfam, zpaths = load_zoo_pe()
    sx, spaths = load_syspe()
    print(f"theZoo PE {len(zx)}（{len(set(zfam))} 家族）  良性 PE {len(sx)}")

    models = {
        "v3.1": os.path.join(CKPT, "availtr_v3.1_ultra.onnx"),
        "v3.2": os.path.join(CKPT, "availtr_v3.2_ultra.onnx"),
    }

    result = {"families": int(len(set(zfam))), "zoo_pe": int(len(zx)), "benign_pe": int(len(sx)), "models": {}}

    for tag, path in models.items():
        pos = score(path, zx)
        neg = score(path, sx)

        entry = {
            "auc": round(float(auc(pos, neg)), 5),
            "zoo_mean": round(float(pos.mean()), 4),
            "benign_mean": round(float(neg.mean()), 4),
            "benign_p99": round(float(np.percentile(neg, 99)), 6),
            "benign_max": round(float(neg.max()), 6),
        }

        # 等误报率工作点
        for target in (0.005, 0.01, 0.02, 0.03):
            t, tpr = at_fpr(pos, neg, target)
            entry[f"thr@fpr{target}"] = round(t, 6)
            entry[f"tpr@fpr{target}"] = round(tpr, 4)

        # 固定阈值下的表现
        for fixed in (0.5, 0.9, 0.95, 0.97, 0.98, 0.99, 0.994091):
            entry[f"tpr@{fixed}"] = round(float((pos >= fixed).mean()), 4)
            entry[f"fpr@{fixed}"] = round(float((neg >= fixed).mean()), 4)

        # 家族覆盖（阈值 0.5，家族内至少一个样本被判恶意）
        fam_hit = {}
        for f, s in zip(zfam, pos):
            fam_hit[f] = fam_hit.get(f, False) or bool(s >= 0.5)
        entry["fam_cover@0.5"] = f"{sum(fam_hit.values())}/{len(fam_hit)}"

        result["models"][tag] = entry
        print(f"\n[{tag}] AUC={entry['auc']}  恶意均值={entry['zoo_mean']}  良性均值={entry['benign_mean']}")
        print(f"      良性 P99={entry['benign_p99']}  Max={entry['benign_max']}")
        print(f"      FPR1%  -> 阈值 {entry['thr@fpr0.01']}, TPR {entry['tpr@fpr0.01']}")
        print(f"      FPR0.5%-> 阈值 {entry['thr@fpr0.005']}, TPR {entry['tpr@fpr0.005']}")
        print(f"      FPR2%  -> 阈值 {entry['thr@fpr0.02']}, TPR {entry['tpr@fpr0.02']}")
        print(f"      @0.5 TPR={entry['tpr@0.5']} FPR={entry['fpr@0.5']}  家族 {entry['fam_cover@0.5']}")
        print("      阈值扫描: " + "  ".join(
            f"{t}:{entry[f'tpr@{t}']}/{entry[f'fpr@{t}']}"
            for t in (0.9, 0.95, 0.97, 0.98, 0.99) if f"tpr@{t}" in entry))

        if tag == "v3.2":
            np.save(os.path.join(LOG, "v32_pos_scores.npy"), pos)
            np.save(os.path.join(LOG, "v32_neg_scores.npy"), neg)
            with open(os.path.join(LOG, "v32_family_scores.json"), "w", encoding="utf-8") as f:
                json.dump({str(k): float(v) for k, v in sorted(
                    {fam: pos[zfam == fam].max() for fam in set(zfam)}.items(),
                    key=lambda kv: kv[1])}, f, ensure_ascii=False, indent=1)

    with open(os.path.join(LOG, "v32_prod_eval.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"\n写入 {os.path.join(LOG, 'v32_prod_eval.json')}")


if __name__ == "__main__":
    main()