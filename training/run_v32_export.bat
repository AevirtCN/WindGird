@echo off
cd /d C:\Users\yuanshi8862\Desktop\WindGird\training
set PY="C:\Users\yuanshi8862\AppData\Local\Programs\Python\Python312\python.exe"
%PY% export_onnx.py --ckpt checkpoints\availtr_v3.2_ultra_best.pt --out checkpoints\availtr_v3.2_ultra.onnx > logs\v32_export.log 2>&1
%PY% quantize.py --ckpt checkpoints\availtr_v3.2_ultra_best.pt --out checkpoints\availtr_v3.2_ultra_int8.pt --sample 40000 >> logs\v32_export.log 2>&1