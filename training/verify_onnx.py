import json, numpy as np, torch, onnxruntime as ort
from model import AvailtrV31Ultra
from train import roc_auc

ck = torch.load("checkpoints/availtr_v3.1_ultra_best.pt", map_location="cpu", weights_only=False)
cfg = ck["config"]
m = AvailtrV31Ultra(width=cfg["width"], hidden=cfg["hidden"], mid=cfg["mid"])
m.load_state_dict(ck["model"]); m.eval()

meta = json.load(open("cache/meta.json", encoding="utf-8"))
val_start = meta["files"][-4]["offset"]
feat = np.load("cache/features.f16", mmap_mode="r")
lab = np.load("cache/labels.u8", mmap_mode="r")
idx = np.arange(val_start, val_start + 5000)
x = np.asarray(feat[idx], dtype=np.float32)
y = np.asarray(lab[idx]).astype(np.int8)

with torch.no_grad():
    t = torch.sigmoid(m(torch.from_numpy(x))).numpy().ravel()

sess = ort.InferenceSession("checkpoints/availtr_v3.1_ultra_single.onnx", providers=["CPUExecutionProvider"])
o = sess.run(None, {"features": x})[0].ravel()

print("max_abs_diff", float(np.abs(t - o).max()))
print("torch_auc", round(roc_auc(y, t), 6), "onnx_auc", round(roc_auc(y, o), 6))
print("sample torch", t[:5].round(4), "onnx", o[:5].round(4))
