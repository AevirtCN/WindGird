# 🛡️ WindGrid Client (MVP)

WindGrid is an ultra-lightweight malware detection engine based on edge machine learning. This repository is for the Windows Client (WinUI 3) of the main program.

⚠️ Notice: This repository contains the client UI, underlying communication mechanisms, and rate-limiting control logic. For the core AI models (1.26MB / 300KB quantized), feature extractors, and training scripts, please refer to the WindGridModel Repository: https://gitee.com/aevirtcn/windgird-model

## ✨ Core Features (Client-side)

* Native WinUI 3 Architecture: Built on C# and .NET 8, providing a smooth, modern, and low-resource dark mode UI experience.
* Security Privilege & Protection: Enforces administrator privileges via app.manifest, laying the groundwork for future SCM (Service Control Manager) anti-kill mechanisms, heartbeat keep-alive, and SetProcessMitigationPolicy calls.
* Smart Circuit Breaker & Cache: Built-in asynchronous communication queue. When cloud rate limits (5 times/min) are triggered, suspicious features are not dropped but encrypted and cached locally (features_cache.json), automatically retrying in the next window.
* Dual-Repository Architecture: The client is distributed independently, while the core scanning engine is fully open-source, ensuring a balance between commercial security and community co-building.

## 🚀 Quick Start (Dev Environment)

Currently in the early MVP stage, it requires Visual Studio 2022 on a Windows environment for compilation.

### Prerequisites
* Windows 10 (version 1809 or higher) / Windows 11
* .NET 8.0 SDK
* Windows App SDK 1.5

### Build Guide
1. Clone this repository:
   git clone https://gitee.com/aevirtcn/windgird.git
2. Open WindGrid.UI.csproj with Visual Studio 2022.
3. Ensure the solution platform is set to x64.
4. Press F5 to build and run.

### Logic Verification (No C# required)
We provide a Python-based verification script for the rate-limiting cache logic:
   python3 mock_uploader.py

## 🛡️ Architecture & Privacy

* Zero Raw File Upload: The client extracts 1220-dimensional features locally and only uploads abstract vectors and SHA-256 hashes. User privacy is strictly protected.
* One-Machine-One-Code: Setup.exe reads the motherboard S/N to claim a Token. Uploader.exe uses the hardcoded Token and device fingerprint for communication, preventing reverse engineering and API flooding.

## ⚖️ License & Legal Boundaries

* This Client Project (WindGrid Client): Licensed under AGPL-3.0.
* Strict Declaration: Any individual or enterprise modifying and providing network services (including cloud APIs, SaaS platforms) based on this project must open-source their entire server and client code.
* Official Client: The standalone .exe installer distributed by the project initiator is a closed-source compiled artifact.

## 🤝 Contribution

Issues and Pull Requests are welcome. For AI model or 1220-dimensional feature extractor topics, please visit the model repository.
