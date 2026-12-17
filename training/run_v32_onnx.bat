@echo off
cd /d C:\Users\yuanshi8862\Desktop\WindGird\training
set PY="C:\Users\yuanshi8862\AppData\Local\Programs\Python\Python312\python.exe"
%PY% -m pip install onnxscript --quiet >> logs\v32_onnx.log 2>&1
%PY% export_onnx.py --ckpt checkpoints\availtr_v3.2_ultra_best.pt --out checkpoints\availtr_v3.2_ultra.onnx >> logs\v32_onnx.log 2>&1
%PY% fp_check.py --per-dir 250 > logs\fp_check.log 2>&1