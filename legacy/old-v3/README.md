<div align="center">
  <img src="./logo.svg" width="120" alt="WindGrid Logo" />
  <h1>WindGrid Client (MVP)</h1>
</div>

<p align="center">
  <b>基于端侧机器学习的超轻量级恶意软件检测引擎</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/License-AGPL--3.0-blue.svg" alt="License" />
  <img src="https://img.shields.io/badge/C%23-.NET%208-purple.svg" alt="C#" />
  <img src="https://img.shields.io/badge/UI-WinUI%203-green.svg" alt="WinUI3" />
  <img src="https://img.shields.io/badge/Platform-Windows-lightgrey.svg" alt="Windows" />
</p>

本仓库为主程序的 Windows 客户端 (WinUI 3) 仓库。

**注意**：本仓库包含的是客户端 UI、底层通信机制与限流控制逻辑。核心的 AI 模型（1.26MB / 300KB 量化版）、特征提取器与训练脚本，请移步至 [WindGridModel 仓库](https://gitee.com/aevirtcn/windgird-model) 获取。

## 核心特性 (主程序端)

*   **原生 WinUI 3 架构**：基于 C# 与 .NET 8，提供流畅、现代且极低资源占用的深色 UI 体验。
*   **安全提权与底层防护**：通过 `app.manifest` 强制要求管理员权限，为后续接入 SCM (服务控制管理器) 防强杀、心跳保活及调用 `SetProcessMitigationPolicy` 做好底层铺垫。
*   **智能熔断与防刷缓存**：内置异步通信队列。当云端限流（5次/分钟）触发时，可疑特征不会被丢弃，而是加密暂存于本地（`features_cache.json`），等待下一个时间窗口自动重试上传。
*   **双仓库分离架构**：客户端独立分发，核心查杀引擎完全开源，保障商业安全与社区共建的平衡。

## 快速开始 (开发环境)

目前项目处于早期 MVP 阶段，需要在 Windows 环境下使用 Visual Studio 2022 进行编译。

### 环境依赖
*   Windows 10 (版本 1809 或更高) / Windows 11
*   .NET 8.0 SDK
*   Windows App SDK 1.5

### 编译指南
1. 克隆本仓库到本地：
   `git clone https://gitee.com/aevirtcn/windgird.git`
2. 使用 Visual Studio 2022 打开 `WindGrid.UI.csproj`。
3. 确保解决方案平台设置为 `x64`。
4. 按下 `F5` 编译并运行项目。

### 通信验证 (无需 C# 环境)
我们提供了一个基于 Python 的防刷缓存逻辑验证脚本，方便跨平台测试：
`python3 mock_uploader.py`

## 架构安全与隐私

*   **零原始文件上传**：客户端在本地提取 1220 维特征后，仅将抽象向量与文件的 SHA-256 上传，绝不触碰用户隐私。
*   **一机一码机制**：安装程序 (`Setup.exe`) 负责读取主板 S/N 并申领 Token，上传模块 (`Uploader.exe`) 负责携带硬编码 Token 与设备指纹进行通信，严防逆向重打包与接口轰炸。

## 开源协议与法务边界

*   本客户端项目 (WindGrid Client)：采用 **[AGPL-3.0](LICENSE)** 协议开源。
*   **严格声明**：任何个人或企业，若修改并在网络（含云端 API 服务器、SaaS 平台）上提供基于本项目的服务，必须同样开源其全部服务端与客户端代码。
*   官方客户端：由项目发起人编译并分发的 `.exe` 独立安装包，属于闭源编译产物。

## 贡献与反馈

欢迎提交 Issue 或 Pull Request。如果您对 AI 模型或 1220 维特征提取器感兴趣，请前往模型仓库参与讨论。
