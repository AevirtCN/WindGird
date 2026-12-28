# WindGird Plus 1.3.4 公测版

![概览](docs/screenshots/app-overview.png)

WindGird Plus 是一个本地恶意软件扫描客户端：**PE 特征提取、模型推理与深度检测全部在 C# 进程内完成**，不需要 Python，也不依赖云端沙箱。扫描、隔离、信任区与历史记录默认只保存在本机 `%LOCALAPPDATA%\WindGird`。

当前版本：**1.3.4 公测版**（版本号以 1.0 为基线，按 `1.0.x`、`1.1.x`、`1.2.x`、`1.3.x` 递增）。

### V1.3.4 更新要点

- **引导与磁盘防护合入本次发布**：标准版与开发版统一升级到 1.3.4；开发版安装包继续包含 `WindGirdBoot.efi`（SHA-256 校验、完整 UEFI 设备路径链式启动 `bootmgfw.efi`、启动前主备 GPT 自检与隔离重建）、内核 GPT 看门狗（每 5 秒检查 LBA0~33 并在异常时写回基线）以及测试签名驱动 `WindGirdKernel.sys`。
- **文件事务与批量删除防护**：文档 / 桌面 / 图片基线镜像、1 秒内 100+ 文件批量修改的高熵勒索判定与回滚询问、批量删除自动恢复和审计提示均随本次安装包一并提供。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.3.4`。

### V1.3.2 更新要点

- **文件事务看门狗**：启动时把文档、桌面、图片镜像到本次开机的回滚保险库；1 秒内修改超过 100 个文件时抽样检查高熵、文件头与扩展名变化。普通批量更新放行；疑似勒索加密时冻结原文件基线，经安全桌面验证询问是否回滚。确认立即恢复；取消则备份保留到下次重启前，重启后自动清除。
- **病毒批量删除镇压**：1 秒内删除达到 100 个文件时自动从基线恢复被删文件与目录，弹出“已阻止病毒批量删除”提示并写入审计日志；普通小批量删除不触发。被删文件基线保留到本次开机结束，避免删除后失去恢复副本。
- **开发版 Boot Guard 与 GPT 防线**：`WindGirdBoot.efi` 支持 SHA-256 校验、完整 UEFI 设备路径链式启动 `bootmgfw.efi`，以及启动前主备 GPT 自检、隔离与重建；内核驱动新增 GPT 看门狗，每 5 秒检查 LBA0~33 并在异常时写回基线。
- **OTA 定时检查**：启动 6 秒后首次检查更新，之后默认每 5 分钟后台检查一次；自动下载并更新、自动下载提示更新、关闭自动更新三种策略保持不变。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.3.2`。

### V1.3.1 更新要点

- **玻璃观感修正**：程序背景改为 80% 不透明表面叠加系统 Acrylic 桌面虚化（避免深色壁纸下文字不可读）；按钮、卡片、导航项、输入框等控件统一为 100% 透明 + 1% 白色磨砂，圆角统一为 12px；悬停 / 按下分别使用 4% / 6% 白色磨砂，并保留极弱的实时鼠标高光。
- **右下角弹窗白框修复**：清理 Win32 原生 `WS_BORDER` / `WS_SYSMENU` / `WS_EX_WINDOWEDGE` 等窗口样式，Win11 同时关闭系统圆角与系统边框色，并按窗口 DPI 重新计算窗口区域圆角；四边与圆角均不再露出白色边框。
- **WPF OOBE 主题同步**：WPF 引导界面底色、卡片、按钮同步为 80% 背景 / 1% 磨砂 / 12px 圆角。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.3.1`。
### V1.3.0 更新要点

- **检测依据详情**：选中扫描结果后，详情区新增「检测依据」卡片，逐项展示模型名称与恶意概率 / 阈值、熵值与高熵窗口、高危 API 命中情况、发布者签名状态、叠加数据与内嵌 PE 偏移、宏 / PDF 主动内容以及沙箱复核结果，不再只给一个分数。
- **一键误报反馈**：可疑 / 恶意结果新增「误报反馈」按钮，在本机 `%LOCALAPPDATA%\WindGird\Feedback` 生成结构化 JSON 报告（含 SHA-256、模型、阈值、标签、检测依据与沙箱结果，不含文件内容），支持打开所在文件夹或复制摘要；不会自动上传。
- **增量扫描缓存**：在模型、阈值与检测策略一致的前提下，路径 / 大小 / 修改时间未变化的干净文件直接跳过重复读盘与 ONNX 推理；只缓存干净结果，恶意 / 可疑项每次都会重新分析。扫描摘要显示「增量跳过 N」，设置页可关闭。缓存只保存在本机 `%LOCALAPPDATA%\WindGird\scan-cache.json`。
- **压缩包内文件不写入缓存**：压缩包与外层文件变化会导致重新解包分析，避免包内样本被旧缓存错误跳过。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.3.0`。
### V1.2.5 更新要点

- **安装解包实时进度**：引导器不再停在 3% 等解压完成后直接跳到 100%；现在按“已解压到临时目录的字节数 / 压缩包总展开大小”每 150ms 刷新进度，并显示已解压 MB 与预计剩余时间（ETA），进度平滑推进到 100%。
- **安装向导实时进度 + ETA**：写入程序文件改为 1MB 分块复制并实时汇报文件数与已写入体积，安装进度条不再用 420ms 滞后动画；右上角显示“预计剩余 X 分 XX 秒”，解析、证书、文件写入、快捷方式各阶段连续过渡。
- **安装日志降噪**：高频进度刷新不再刷屏安装日志，只更新状态行；日志仍保留关键阶段与结果。
- **大文件可中途取消**：分块复制过程中也会检查取消令牌，不再等单个大文件复制完才响应取消。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.2.5`。

### V1.2.4 更新要点

- **OTA 默认自动下载并更新**：默认策略改为启动后自动检查、自动下载并校验 WindGird 发布证书签名，随后静默安装并重启；在「设置 → 关于 → 软件更新」可切换为「自动下载，但提示更新」或「不配置自动更新（关闭）」。已下载且校验通过的更新包会复用，不重复下载；UAC 取消后 1 小时内不再反复自动提示。
- **安装器支持全新安装 / 更新安装 / 恢复配置**：检测到已安装 WindGird 时先让用户选择。更新安装只替换内容有变化的文件并保留配置；全新安装彻底移除旧程序与全部用户配置，可选先把原配置压缩为 `WindGirdConfigBackup-日期-时间.bin` 备份到指定目录；重新运行安装程序可选择「恢复我的配置」并选中该 `.bin` 文件恢复。备份只含配置（设置、历史、信任区、登录凭据等），不包含隔离区样本、沙箱临时文件与 OTA 下载缓存；恢复时会保留本机已有的隔离区/沙箱目录。
- **CLI 增强**：新增 `--install-mode update|fresh`、`--backup-dir <目录>`、`--backup-config <目录>`、`--restore-config <文件.bin>`；修复 Boot 透传参数顺序导致的 `--silent` 识别问题。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.2.4`。

### V1.2.3 更新要点

- **WPF 窗口去白边**：去掉 WPF OOBE 与旧版弹窗外层 1px 白色描边，Win10 下不再调用会叠加系统白框的 DWM 扩展边框；玻璃区域只保留圆角与阴影。
- **WPF 按钮文字修复**：修正透明按钮前景色被误设为近透明的问题。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.2.3`。

### V1.2.2 更新要点

- **液态玻璃界面**：主窗口、页面卡片与右下角弹窗改为系统 Acrylic 桌面虚化 + 极弱实时鼠标高光（该版本观感已在 V1.3.1 修正为 80% 背景 + 1% 控件磨砂）；去掉 Win10 白色系统标题栏，改为透明自定义标题栏与无边框圆角窗口。
- **扫描卡顿修复**：推理日志、发现项与进度更新改为后台队列批量刷新 UI，滚动合并为每批一次，修复扫描到数千文件后界面无响应的问题。
- **模型状态徽标修复**：扫描页右上角状态徽标缩短为“就绪/加载中/未就绪”，避免窄窗口下被裁成椭圆形。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.2.2`。

### V1.2.1 更新要点

- **OTA 热更新**：新增客户端在线更新流程 —— 启动后后台检查（可在设置里关闭），或在「设置 → 关于 → 软件更新」手动检查；从 Gitee（优先）/ GitHub Release 获取最新标准版安装包，下载到 `%LOCALAPPDATA%\WindGird\Updates`，校验体积与 WindGird 钉死发布证书的 Authenticode 签名后，以 `--silent` 静默覆盖安装并自动重启。只提示、不自动下载或安装；不会误装 For Development（内核驱动）版本。
- **静默更新引导器**：`WindGirdPlusSetup.exe --silent --dir <安装目录> --launch` 现在完全隐藏引导窗并透传参数，供 OTA 与无人值守更新使用。
- **OOBE 图标修复**：WPF OOBE 宿主与单文件引导器嵌入真实 `Assets/WindGird.ico` 与 `WindGird-256.png`，修正此前 OOBE 任务栏/窗口显示默认占位图标的问题；左侧品牌区改为真实 Logo。
- **版本号**：主程序、安装器、WPF 宿主、Boot 引导器统一为 `1.2.1`。

### V1.2.0 更新要点

- **模型目录从 2 个扩到 6 个**：默认切到 `Availtr V3.2-Speedy`，新增 `V3.2-Max`、`V3.2-Turbo`、`M1`、`V3.2-Ultra`、`V3.2`；`V3.1-Ultra` 因 32 位 PE 误报过高（~11.5% @0.90）已下架。
- **旧配置自动迁移**：V1.1.5 的 `ModelId=v3.2` 映射到 `V3.2-Ultra`，`v3.1` 映射到 `V3.2-Ultra`，阈值自动重置为该模型推荐工作点（0.90）。
- **模型选型依据（2026-12-21 误报审计）**：

| 模型 | 文件 | AUC | TPR@FPR=1e-3 | 真实 PE 误报（3,454） | EMBER 良性误报 @0.90 |
|---|---|---|---|---|---|
| V3.2-Speedy（默认） | `availtr_v3.2_speedy.onnx` | 0.99937 | 94.21% | 0 | 0.11%–0.15% |
| V3.2-Max | `availtr_v3.2_max.onnx` | 0.99720 | 82.55% | 0 | 0.21%–0.46% |
| V3.2-Turbo | `availtr_v3.2_turbo.onnx` | 0.99500 | 89.80% | 0 | 0.10%–0.17% |
| M1 | `availtr_m1.onnx` | 0.98271 | 82.05% | 0 | 0.19%–0.21% |
| V3.2-Ultra | `availtr_v3.2_ultra.onnx` | 0.99662 | 79.06% | 0 | 0.14%–0.47% |
| V3.2 | `availtr_v3.2.onnx` | 0.99593 | 78.15% | 0 | 0.58%–0.65% |

- **PE 特征口径修正**：对齐 EMBER2024 官方记录 —— COFF / DLL 特性位按真实位掩码映射、节区属性使用 `CNT_CODE` 等官方命名并补齐对齐位、数据目录首位补 `has_relocs`、PE magic 按数值参与特征、节区/入口名小写化；`training/extract_ember.py` 同步修正。
- 完整审计报告见模型仓库 `docs/FP_AUDIT_2026-12-21.md`。

### WindGird For Development（内核驱动 + 测试签名版）

仓库还提供一个**仅限开发测试**的分支版本：`WindGird For Development`。它额外包含 WDM 内核驱动
`WindGirdKernel.sys`（进程/镜像加载监控）与安装器开发版流程：红色风险警告 + 强制确认复选框，
安装时自动执行 `bcdedit /set testsigning on` 并导入测试签名证书；卸载时自动恢复 `testsigning off` 并清理驱动。

> ⚠️ 测试模式开启时，部分游戏和反作弊程序（及依赖驱动签名的安全软件）将无法正常运行，请确认后再安装。
> 普通版 WindGird Plus 不包含驱动、不会开启测试模式，行为不变。

详见 [docs/WINDGIRD_FOR_DEVELOPMENT.md](docs/WINDGIRD_FOR_DEVELOPMENT.md)；构建入口 `tools/build-dev.ps1`，
CI 工作流 `.github/workflows/build-dev.yml`。

## 主要能力

- **检测模型**：内置 6 个 Availtr 模型 —— 默认 `Availtr V3.2-Speedy`，可切换 `V3.2-Max` / `V3.2-Turbo` / `M1` / `V3.2-Ultra` / `V3.2`（阈值均为 0.90，切换模型时自动套用该模型推荐阈值）；1,537 维 PE 特征向量，ONNX Runtime 1.20.1 CPU 推理。
- **扫描模式**：智能扫描、全盘扫描、自定义扫描、右键菜单「用 WindGird 扫描」。
- **深度检测**：内嵌 7-Zip 解包（均衡 1 层 / 深度 2 层）、图片 / PDF / Office 叠加数据与内嵌 PE、宏与 PDF 主动内容、熵值检测、沙箱行为复核。
- **发布者签名信任**：仅放行两类文件——微软签名（含系统目录签名）和本程序钉死证书指纹的签名；第三方签名、无签名或校验失败的文件仍走模型判定。
- **隔离区**：AES-256-GCM 加密保存、DPAPI 主密钥、还原与彻底删除；危险操作前经过安全桌面人工验证码闸门。
- **实时防护**：无内核驱动方案，监听桌面 / 下载 / 文档 / 临时目录 / 启动项等目录，发现命中阈值立即加密隔离。
- **历史与审计**：本地扫描历史、CSV 导出、带哈希链的审计日志。
- **WinUI 3 + WPF 混合渲染**：主界面由 WinUI 3 承载，右下角拦截/扫描提示与 OOBE 由独立 WPF 渲染层绘制，窗口圆角与边缘可自定义；V1.1.5 OOBE 改为简洁浅色界面（左侧步骤导航、配置卡片、右下角浅色警示窗），结束后以关键帧「先快后慢」放大补间过渡到主界面。
- **OOBE 配置预设与开机自启**：支持「均衡推荐 / 极致防护 / 轻量」一键套用，并可设置开机自动启动。
- **系统安全体检**：概览页新增一键体检，汇总实时防护、浏览器预检、沙箱、签名信任、开机自启、UAC 与样本授权状态并给出评分。
- **样本共享与一键 OAuth（可选）**：同意后才会上传样本；无需填写 Client ID / Secret / 仓库所有者，点击授权直接打开浏览器完成 GitHub Device Flow 或 Gitee OAuth（内置回调 `127.0.0.1:18320`），固定提交到官方样本库 `AevirtCN/WindGird-Features`；客户端自动 fork 仓库 → 新建分支 → 提交样本与元数据 → 创建 Pull Request。
- **浏览器下载提前检测**：读取 Edge / Chrome / Brave / Firefox 历史记录嗅探下载链接，最多 64 线程预取到本机沙箱预检；命中恶意后立即清理浏览器临时/最终下载文件并加入 URL 阻断列表，同时弹出右下角 WPF 警示窗。可在设置中随时关闭。
- **沙箱防逃逸强化**：低完整性令牌 + 禁用特权受限令牌 + Job Object 强约束，令牌或 Job 分配失败时 fail-closed 直接终止，不回退普通令牌，不允许子进程逃逸。
- **安装与卸载**：单文件安装包安装根证书、快捷方式、右键菜单与系统卸载项；开始菜单、设置 → 应用、设置页均提供卸载入口，卸载时可选择保留或删除本机用户数据。

## 界面截图

![OOBE 欢迎](docs/screenshots/oobe-welcome.png)

![OOBE 防护设置](docs/screenshots/oobe-protection.png)

![OOBE 外观设置](docs/screenshots/oobe-appearance.png)

![拦截弹窗](docs/screenshots/toast-guard.png)

![扫描](docs/screenshots/app-scan.png)

![隔离区](docs/screenshots/app-quarantine.png)

![设置](docs/screenshots/app-settings.png)

## 目录结构

```
WindGird/
├── WindGird.UI.csproj          # 主程序（WinUI 3 + WPF 混合 / .NET 8）
├── Wpf/                        # WPF 渲染层：OOBE、右下角弹窗、液态玻璃主题
├── App.xaml(.cs)               # 入口、命令行开关与 OOBE 调度
├── MainWindow.xaml(.cs)        # 导航外壳
├── Models/                     # 数据模型
├── Services/                   # 扫描、模型、隔离、信任、审计、实时防护
│   ├── Engine/                 # 模型目录、推理强度、7z 解包
│   ├── Pe/                     # PE 解析与 1537 维特征提取
│   ├── Security/               # 加密、签名信任、安全桌面闸门、强化沙箱
│   ├── Browser/                # 浏览器下载嗅探、64 线程预取与恶意阻断
│   └── Sharing/                # OAuth、样本库 fork / PR 上传
├── ViewModels/                 # MVVM 视图模型
├── Views/                      # 概览 / 扫描 / 隔离区 / 信任区 / 历史 / 设置 / OOBE
├── Installer/                  # 安装向导 + 单文件引导器 + 卸载脚本
├── Service/                    # 可选 LocalSystem 守护服务
├── Cli/                        # 命令行工具
├── tools/                      # 构建、签名、打包与扫描回归工具
├── training/                   # 训练与导出脚本（权重单独存放）
├── native/                     # app-local VC++ 运行库
├── docs/screenshots/           # 当前版本界面截图
├── LICENSE                     # 许可证
└── logo.svg                    # 项目 Logo
```

## 模型仓库

模型权重与训练检查点单独维护在：

- Gitee：<https://gitee.com/aevirtcn/windgird-model>
- GitHub 镜像：<https://github.com/AevirtCN/windgird-model>

（样本共享仓库为另一个仓库：<https://github.com/AevirtCN/WindGird-Features>）

将模型仓库中的 6 个 ONNX 放入 `training/checkpoints/` 后即可从源码构建（构建时会复制到输出目录的 `Assets/`）：

```
availtr_v3.2_speedy.onnx   # 默认
availtr_v3.2_max.onnx
availtr_v3.2_turbo.onnx
availtr_m1.onnx
availtr_v3.2_ultra.onnx
availtr_v3.2.onnx
```

## 构建

环境要求：Windows 10/11 x64、.NET 8 SDK、Visual Studio 2022（含 Windows App SDK / C++ 桌面负载）。

```powershell
# 主程序
dotnet build WindGird.UI.csproj -c Release -p:Platform=x64

# 发布主程序
dotnet publish WindGird.UI.csproj -c Release -r win-x64 --self-contained true `
  -p:WindowsAppSDKSelfContained=true -p:PublishReadyToRun=false -p:Platform=x64 -o dist\payload-app

# 扫描回归（含签名信任断言）
dotnet run --project tools\scan-harness\ScanHarness.csproj -c Release
```

安装包通过 `tools/build-merged.ps1` 组装载荷，再由 `tools/make-single.ps1` 生成单文件安装程序。

## 使用说明

1. 运行 Release 附件中的 `WindGirdPlusSetup-v1.3.4.exe`，按向导完成安装；安装包会安装本机根证书、桌面与开始菜单快捷方式、右键菜单和系统卸载项。
2. 首次启动进入 OOBE，按需开启实时防护、模型强度、外观与样本上传授权。
3. 在「扫描」页选择智能 / 全盘 / 自定义扫描；在「隔离区」查看与还原被隔离文件；在「信任区」管理按哈希放行的文件。
4. 需要贡献样本时，先在设置中同意上传并绑定 GitHub / Gitee 账户，再在扫描结果或隔离区点击「提交样本」。
5. 卸载：开始菜单 `WindGird → 卸载 WindGird Plus`、Windows「设置 → 应用 → 已安装的应用」或应用内设置页「卸载 WindGird Plus…」。卸载程序会移除安装目录、快捷方式、右键菜单、系统卸载项与根证书，并询问是否同时删除用户数据。

## 说明

- 扫描结果为模型推断，不构成绝对安全保证；高风险文件请结合多引擎复核后再处置。
- 样本上传默认关闭，只有明确同意并绑定账户后才会把选中样本原样公开到样本库仓库。
- 项目许可证见 [LICENSE](LICENSE)。