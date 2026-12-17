"""对拍脚本：C# 向量化器 vs training/features.py。

用法： py compare_vector.py rec.json cvec.txt
"""
import json
import sys

import numpy as np

sys.path.insert(0, r"C:\Users\yuanshi8862\Desktop\WindGird\training")
import features  # noqa: E402

rec = json.load(open(sys.argv[1], encoding="utf-8"))
c = np.loadtxt(sys.argv[2], delimiter=",", dtype=np.float64)

p = features.featurize(rec).astype(np.float64)
print("dims", c.shape, p.shape)
d = np.abs(c - p)
print("max abs diff %.3e at %d" % (d.max(), int(d.argmax())))
bad = np.where(d > 1e-6)[0]
print("mismatched dims:", len(bad))
for i in bad[:40]:
    print("  ", i, "c#=%.6f py=%.6f" % (c[i], p[i]))
