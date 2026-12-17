# WindGird Plus 2.0

WindGird 是一个本地恶意软件扫描客户端：**PE 特征提取和模型推理全部在 C# 进程内完成**，
不需要 Python，扫描过程不联网。除可选的 LocalSystem 守护服务（见第 11 章）外，运行时不依赖任何后台进程。

- UI：WinUI 3（Windows App SDK 1.6）+ .NET 8，MVVM（CommunityToolkit.Mvvm）
- 模型：Availtr V3.1-Ultra（1,537 维输入 → 恶意概率），ONNX Runtime 1.20.1 CPU 推理
- 数据：扫描历史与设置只写 `%LOCALAPPDATA%\WindGird`，不上传任何内容

![待机](docs/screenshots/scan-idle.png)

---

## 1. 目录结构

```
WindGird/
├── WindGird.UI.csproj         # UI 工程（WinExe / WinUI 3 / net8.0-windows）
├── app.manifest               # DPI 感知 + Win10/11 兼容声明
├── App.xaml(.cs)              # 应用入口，持有 MainWindow 静态引用
├── MainWindow.xaml(.cs)       # NavigationView 外壳：扫描 / 隔离区 / 信任区 / 历史 / 设置 / 退出
├── Models/
│   ├── PeRecord.cs            # 特征记录（字段名与训练 JSONL 对齐）
│   └── ScanModels.cs          # 扫描结果、历史记录、结论配色
├── Services/
│   ├── LocalScanner.cs         # ONNX 会话 + 推理（单例）
│   ├── AppSettings.cs          # 设置读写
│   ├── HistoryStore.cs         # 历史落盘 / CSV 导出
│   ├── QuarantineStore.cs      # 隔离区：加密入库 / 覆写删除 / 还原
│   ├── TrustStore.cs           # 信任区：按 SHA-256 或路径命中
│   ├── AuditLog.cs             # 审计日志（JSONL + prev 哈希链）
│   ├── Security/
│   │   ├── CryptoBox.cs        # AES-256-GCM + DPAPI 主密钥 + 派生子密钥
│   │   ├── SecureDesktopGate.cs# 安全桌面人机验证（user32 自绘窗口）
│   │   └── DangerActionGuard.cs# 危险操作统一闸门（含降级通道）
│   └── Pe/
│       ├── PeExtractor.cs      # PE 解析：DOS/COFF/可选头/节/导入/导出/数据目录/Rich/Authenticode
│       ├── FeatureVectorizer.cs# 1537 维向量化（training/features.py 的逐行移植）
│       ├── StringFeatures.cs   # 字符串统计与关键词计数
│       ├── ScanOutcome.cs      # 推理结论（与 UI 解耦）
│       └── NotPeFileException.cs
├── ViewModels/                 # Scan / History / Settings / Quarantine / Trust
├── Views/                      # ScanPage / QuarantinePage / TrustPage / HistoryPage / SettingsPage
├── Service/                    # 可选：LocalSystem 守护服务（独立工程，零第三方依赖）
├── tools/                      # 安装/卸载守护服务、一键构建脚本
├── native/                     # VC++ 运行库（app-local 分发）
├── Cli/                        # 命令行工具（共用 Services/Pe 与 LocalScanner）
├── training/                   # 训练工程 + checkpoints + 特征缓存
└── docs/screenshots/
```

---

## 2. 推理链路

```
文件字节
  ├─ SHA-256
  ├─ 字节直方图(256) + 字节熵直方图(256)
  ├─ general(7) strings(100) keywords(48)
  ├─ header(91) sections(172) datadirs(19) rich(33) auth(8)
  └─ impexp(547)
        ↓  1×1537 float32
   onnxruntime InferenceSession("features" → "score")
        ↓  score ≥ 阈值 ? 恶意 : 安全
```

向量布局（与训练侧完全一致）：

| 段 | 偏移 | 维度 |
| --- | --- | --- |
| hist | 0 | 256 |
| byteent | 256 | 256 |
| general | 512 | 7 |
| strings | 519 | 100 |
| keywords | 619 | 48 |
| header | 667 | 91 |
| sections | 758 | 172 |
| datadirs | 930 | 19 |
| rich | 949 | 33 |
| auth | 982 | 8 |
| impexp | 990 | 547 |

关键实现细节（改错任意一条都会让分数整体偏移）：

- 直方图按**总和**归一；`printabledist` 按**最大值**归一。
- 所有计数走 `log1p / scale` 后 clip 到 1，所有比例 clip 到 [0,1]。
- 字符串类特征一律 `crc32(name) % buckets` 分桶 —— 必须用 **zlib CRC-32**（多项式 0xEDB88320，初值/末值 0xFFFFFFFF），
  不能用 `System.IO.Hashing.Crc32`（约定不同会导致分桶整体错位）。代码里是手写的 `Crc32`。
- 导入函数计分桶最多取前 400 个函数，累加后 `min(x,3)/3`。
- 导入表按 32/64 位可选头区分 thunk 宽度，不再靠指针猜测。

---

## 3. 编译与运行

环境：Windows 10 1809+ / Windows 11，.NET SDK 8.0（本项目实测 8.0.428），VS Code + C# Dev Kit（可选）。

```powershell
# 在 WindGird 目录下
dotnet restore
dotnet build .\WindGird.UI.csproj -c Debug
.\bin\Debug\net8.0-windows10.0.19041.0\win-x64\WindGird.exe
```

也可以直接 `dotnet run --project .\WindGird.UI.csproj`。

工程是**未打包（`WindowsPackageType=None`）**的 WinAppSDK 自包含应用：
`WindowsAppSDKSelfContained=true` + `RuntimeIdentifier=win-x64`，目标机无需安装 Windows App Runtime。
代价是输出目录里有一份 WinAppSDK 运行时（约 100 MB）。

命令行工具（批量扫描 / 特征调试）：

```powershell
dotnet build .\Cli\WindGird.Cli.csproj -c Release
.\Cli\bin\Release\net8.0\win-x64\WindGird.Cli.exe scan  C:\Windows\System32\notepad.exe
.\Cli\bin\Release\net8.0\win-x64\WindGird.Cli.exe batch C:\Windows\System32
.\Cli\bin\Release\net8.0\win-x64\WindGird.Cli.exe record C:\path\a.exe a.json   # 导出特征记录
.\Cli\bin\Release\net8.0\win-x64\WindGird.Cli.exe vector C:\path\a.exe          # 导出 1537 维 CSV
```

---

## 4. 模型与运行库的部署

- **模型**：`training\checkpoints\availtr_v3.1_ultra.onnx`（7.5 MB）在构建时通过
  `<Content Link="Assets\availtr_v3.1_ultra.onnx" CopyToOutputDirectory="PreserveNewest">`
  复制到输出目录 `Assets\`。运行时按以下顺序查找：
  `Assets\` → 程序根目录 → 向上 6 层里的 `training\checkpoints\`（方便开发期直接跑）。
- **VC++ 运行库**：`onnxruntime.dll` 依赖 `msvcp140.dll` / `msvcp140_1.dll` / `msvcp140_atomic_wait.dll`
  / `vcruntime140.dll` / `vcruntime140_1.dll`。这些文件放在 `native\`，构建时平铺复制到输出目录，
  因此**目标机没装 VC++ Redistributable 也能跑**。
- **System32 里的旧 onnxruntime.dll**：Windows 自带的 Windows ML 有一份同名 DLL，
  默认搜索顺序会先命中它，报 `EntryPointNotFoundException: OrtGetApiBase`。
  `LocalScanner` 的静态构造函数会先按完整路径预加载 NuGet 包里那份原生库，把这个问题顶掉。

---

## 5. 验证记录（本机实测）

1. **向量化器逐维对拍**：把 `record` 导出的记录 JSON 交给 `training/features.py` 重新 `featurize`，
   与 C# 输出比较，**1537 维全部一致，最大绝对误差 2.35e-08**（float32 舍入级）。
2. **误报抽样**：`C:\Windows\System32` 随机 300 个 EXE/DLL，
   阈值 0.994091 下 **0 个误报**，分数中位数 0.0014，p90 0.0103，p99 0.1373。
3. **端到端**：`notepad.exe` → 安全，恶意概率 0.0023（UI 显示置信度 99.8%），推理 ~85–200 ms
   （首次含模型加载约 1 s）。

![安全](docs/screenshots/scan-clean.png)

---

## 6. 已知限制与取舍

这些是"能跑通、但和训练数据源不完全等价"的地方，写清楚比藏起来好：

- **PE 记录语义是复刻，不是逐字节还原原始提取器**。原始 JSONL 已删除，无法反查每条记录的
  确切生成方式，因此下列字段按 EMBER/MOTIF 的公开语义实现：
  `size_ratio = 节 RawSize / 文件大小`、`vsize_ratio = 节 VirtualSize / 文件大小`、
  `section.props` / `dll_characteristics` / `coff.characteristics` 用 LIEF 风格的字符串名。
- **Authenticode**：用 `SignedCms` 解析 PE 安全目录，给出证书数、自签名、无时间戳、
  最新签名时间；`empty_program_name` 与 `signing_time_diff` 恒为 0（需要解析 SpcIndirectDataContent，
  对判定影响很小，暂未实现）。
- **keywords（48 维）**用的是内置的一份可疑字符串词表（`PeExtractor.Keywords`），
  与原始提取器的词表可能不同。这一段的分布偏差是当前最大的不确定性来源。
- **非 PE 文件直接拒绝**（`NotPeFileException`）。模型只在 PE 上训练过，
  对 PNG/文本会输出毫无意义的分数，UI 上宁可说"不是有效的 PE 文件"。
- **模型本身有偏差**：`calc.exe`（Win10 旧版 UWP 存根）恶意概率 0.67，
  真实恶意样本未做回归（本机没有样本集）。阈值可调，但不要据此认为"低分即绝对安全"。
- 历史文件整文件读写（条目上限 5000，实际使用无感）；扫描串行，不并行。

---

## 7. 设置与数据

`%LOCALAPPDATA%\WindGird\settings.json`

| 键 | 默认 | 说明 |
| --- | --- | --- |
| MaliciousThreshold | 0.994091 | 验证集 FPR=1e-3 的 operating point |
| TimeoutSeconds | 60 | 单文件扫描超时（超时取消） |
| HistoryLimit | 200 | 历史最多保留条数 |
| Theme | System | System / Light / Dark（重启生效） |

`history.json` 存扫描历史；导出 CSV 写到 `%USERPROFILE%\Downloads`，UTF-8 带 BOM。

设置页有**运行自检**按钮：用 `notepad.exe` 跑一遍完整链路，用来确认模型和特征提取都正常。

---

## 8. 常见问题

- `DllNotFoundException: onnxruntime` / `0x8007007E`：`native\` 里的 VC++ 运行库没被复制到输出目录，
  重新 `dotnet build`，或手动把 5 个 DLL 拷到 exe 旁边。
- `EntryPointNotFoundException: OrtGetApiBase`：加载到了 `C:\Windows\System32\onnxruntime.dll`。
  确认 `LocalScanner` 的静态构造函数没被裁掉，且 NuGet 的原生库在输出目录里。
- `Could not load file or assembly 'Microsoft.WindowsAppRuntime'`：把 `WindowsAppSDKSelfContained`
  保持为 `true`，或给目标机装 Windows App Runtime 1.6。
- 启动闪退、无窗口：多为 `app.manifest` 被替换导致 DPI/兼容声明丢失，或输出目录缺少 `Assets\*.onnx`。
- `dotnet run` 报架构不匹配：本工程固定 `win-x64`；ARM64 机器需把 `Platforms` 和
  `RuntimeIdentifier` 一起改成 `win-arm64`。
---

## 9. 隔离区、信任区与加密

**隔离区**（`%LOCALAPPDATA%\WindGird\quarantine`）

扫描页判定恶意后，点「隔离并加密」会走三步，任何一步失败都会回滚，保证"要么成功、要么原样不动"：

1. 把原文件整体读入内存，用 AES-256-GCM 加密写出到 `quarantine\files\<id>.wgq`；
2. 对原文件做随机覆写：≤64 MB 全量覆写，更大的文件覆写首尾各 1 MB 后 `Flush(true)`；
3. 删除原文件。删不掉（被占用、只读）就删除刚写出的密文并报错。

索引 `quarantine\index.wgi` 本身也是加密的，用独立子密钥，即使被人拿到文件也读不出"隔离过哪些路径"。

**信任区**（`trust.wgt`，同样加密）

- 命中规则：SHA-256 相同 **或** 完整路径相同（换目录的同哈希文件照样命中，被篡改过的文件哈希变了就不会命中）；
- 默认行为：仍然推理，只在界面上标"已在信任区"，不触发隔离；
- 设置页可开启「信任区文件直接放行」，命中即跳过推理，结论显示为 `✔ 信任`（不运行模型）。

**密钥体系**

```
主密钥 32B（随机）→ DPAPI(CurrentUser, entropy="WindGird.Vault.v1") → keys\master.key
        ↓ HMACSHA256 派生
   quarantine-file / quarantine-index / trust-list 三个用途子密钥
```

- 密文格式：`"WGQ2" | ver(1) | nonce(12) | tag(16) | ciphertext`，AAD 绑定条目 id，换条目拼接必然解密失败；
- 换 Windows 账户或换机器后主密钥解不开，隔离区与信任表都会失效（这是设计目标，不是缺陷）；
- 所有危险动作写 `audit.log`，每条记录带前一条的哈希，删改中间行会让链条对不上。

## 10. 危险操作的人机验证（安全桌面）

触发人工确认的动作：**隔离文件、还原隔离文件、删除隔离条目、清空隔离区、加入信任区、移除信任、清空信任、关闭主程序**。

实现方式（`Services/Security/SecureDesktopGate.cs`，纯 user32，无第三方库）：

1. **默认模式：同桌面全屏遮罩。** 在当前输入桌面上建一个 `WS_POPUP` 全屏窗口压在最上层，并装 `WH_MOUSE_LL` / `WH_KEYBOARD_LL` 低层钩子，键鼠只能进这个窗口，点空白既不计数也不关闭；
2. **可选模式：独立内核桌面（实验，设置页开关，默认关）。** `CreateDesktopW` + `SwitchDesktop` 切到一个与 `Default` 平级、同属 `WinSta0` 的 desktop，其它窗口确实收不到输入；
3. 两种模式共用一套 GDI 自绘界面：白卡片 / 深色卡片实时跟随系统 `AppsUseLightTheme`，上面画标题、说明、6 位随机码、6 个输入格、剩余次数小圆点和剩余时间进度条；
4. 键盘只收 0-9 与 Backspace/Enter/Esc，最多 3 次；总超时默认 300 秒。独立桌面模式另有 45 秒"收不到任何键鼠输入"判定（`WINDGIRD_GATE_SILENT_SEC` 可覆盖），一到就自动降级成遮罩——远程软件只镜像 Default 桌面，没有这个判定就会演成"屏幕卡住、什么也干不了"；
5. 超时与"不可见"判定跑在独立的 `System.Threading.Timer` 看门线程上，结论用 `PostMessageW` 投回窗口线程。历史实现用 `WM_TIMER`，被全屏 GDI 重绘饿死，超时判定根本不执行，这是"超时了也回不来"的直接原因；销毁窗口也只在窗口线程做（`DestroyWindow` 跨线程必失败）。

**关于截屏**：只有独立桌面模式才设 `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`（那个桌面本来也不在任何镜像链路里，属于双保险）。遮罩模式**故意不设**——远程软件和录屏靠抓屏工作，设了用户就只看见一块黑框，既读不到验证码也没法输入，那才是真把人锁死。

**降级通道**：`DesktopInvisible`（切了桌面但没人能看见）→ 自动换遮罩重跑一遍；`Unavailable`（连窗口都建不出来）→ 退回应用内 `ContentDialog`，并明确写出"降级模式"——不静默降级，也不假装安全。

## 11. 守护服务（LocalSystem，可选）

`Service/WindGird.Service.csproj` 是一个不依赖任何 NuGet 包的独立可执行文件，直接 P/Invoke `advapi32` 与 SCM 对话。

```powershell
# 需要管理员 PowerShell
dotnet build .\Service\WindGird.Service.csproj -c Release
.\Service\bin\Release\net8.0-windows\win-x64\WindGird.Service.exe install     # 注册为自动启动的 LocalSystem 服务
.\Service\bin\Release\net8.0-windows\win-x64\WindGird.Service.exe status      # 查看状态
.\Service\bin\Release\net8.0-windows\win-x64\WindGird.Service.exe ticket      # 授权停止（写 60 秒票据）
.\Service\bin\Release\net8.0-windows\win-x64\WindGird.Service.exe uninstall   # 卸载
```

也可以直接用 `tools\install-service.ps1` / `tools\uninstall-service.ps1`。

**它到底做了什么**

- 服务以 LocalSystem 身份常驻，状态回报里**不上报 `SERVICE_ACCEPT_STOP`**，所以 `sc stop`、`net stop`、服务管理器里的"停止"、`taskkill` 打服务句柄，都会立刻拿到 `ERROR_SERVICE_CANNOT_ACCEPT_CTRL (1052)`——从调用方看就是"这服务坏了，关不掉"；
- 唯一能停它的路径：能读到 `C:\ProgramData\WindGird\control\service.key` 的程序（该目录用 `icacls` 去掉继承，只留 SYSTEM 与 Administrators）生成 HMAC 票据写进 `stop.ticket`，服务 2 秒内校验通过才自行退出；
- 系统关机（`SERVICE_CONTROL_SHUTDOWN`）正常放行，不会拖住关机。

**没有做的事（不要误会）**

"从底层拦掉 SCM 请求"需要在内核里 hook `services.exe` 的 RPC 或过滤 SCM 通信，那属于系统级篡改，会让整个服务控制子系统变得不可预测，也可能被反作弊/安全软件当成恶意行为。本工程没有实现、也不会实现这一层。上面这套"不接受 STOP + 票据授权"是应用层能做到的等价效果：**攻击者拿不到密钥就停不掉，拿到了就说明它已经是管理员**——而管理员权限本身已经能做出比停服务更糟的事。

## 12. 本轮优化清单

| 项 | 说明 |
| --- | --- |
| 隔离区 / 信任区 | 完整页面：还原、永久删除、全部清除、手动信任本地文件、按哈希移除 |
| 加密 | AES-256-GCM + DPAPI 主密钥 + 用途派生；索引与信任表整体加密；密文 AAD 绑定 id |
| 覆写删除 | 隔离入库后随机覆写原文件再删除，失败整体回滚 |
| 安全桌面验证 | 独立桌面 + 自绘窗口 + 6 位随机码 + 禁截屏 + 3 次/90 秒限流 + 明确降级 |
| 关闭程序拦截 | `AppWindow.Closing` 先取消，验证通过才真正 `Close()` |
| 审计日志 | JSONL + prev 哈希链，设置页可直接看最近 12 条 |
| 信任区放行开关 | 设置页 ToggleSwitch，命中即跳过推理（默认关闭） |
| UI 改版 | 统一卡片/标题/元信息样式；扫描页改为「虚线拖放区 + 左侧色条结论卡 + 信息操作条」；导航扩到 6 项 |
| 守护服务 | LocalSystem 常驻，拒绝一切非授权停止，票据授权退出 |
| 工程隔离 | `Service\**` 与 `Cli\**` 都不参与 UI 工程编译，互不干扰 |

### 踩过的坑（供后续维护）

- **XAML 编译器会静默失败**：只要 `Page` 项里存在任何错误（包括一个不存在的 `Symbol` 枚举值），`XamlCompiler.exe` 只返回退出码 1、不打印任何信息。排错时先删掉 `obj\Debug\...\win-x64\input.json` 再编译，然后二分替换 XAML。
- `SymbolIcon Symbol="Lock"` 在 WinUI 3 下会触发上述静默失败，本工程导航图标统一改用 `FontIcon` + Segoe MDL2 字形。
- C# 编译错误会让 XAML pass2 报 `MSB3073`，把真正的 `CSxxxx` 盖住；先确保 `csproj` 单独编译干净。
- 隔离区文件与设置放在同一 `%LOCALAPPDATA%\WindGird` 下，卸载时请不要手删 `keys\master.key`，否则隔离区永久无法还原。

## 13. 图标（透明底）

设计稿是三根倾斜栅栏 + 一条横向扫描光带，线色从 `#3FB950` 渐变到 `#00F2FE`，**全部背景透明**，没有底板、没有描边框。

| 产物 | 路径 | 用在哪 |
| --- | --- | --- |
| 多尺寸 ICO | `Assets\WindGird.ico` | EXE 资源（`<ApplicationIcon>`）、标题栏、任务栏、Alt-Tab、资源管理器 |
| 256 / 64 / 32 PNG | `Assets\WindGird-*.png` | 应用内品牌块（导航栏 PaneHeader）、文档与商店素材 |
| 原始设计稿 | `Assets\WindGird.svg` | 后续改色/改尺寸的唯一真源 |

重新生成（改了 SVG 或想换尺寸时）：

```
powershell -ExecutionPolicy Bypass -File tools\make-icon.ps1
```

脚本用 GDI+ 按 16/20/24/32/40/48/64/96/128/256 十个尺寸分别栅格化，再打包成 ICO（全部 32bpp DIB 帧，任何老式 Icon 加载器都认）。小尺寸（≤32px）会自动把描边加粗到至少约 1.15px，否则 6/200 的线宽在 16px 下会直接消失。

代码里的两处接入：

- `WindGird.UI.csproj`：`<ApplicationIcon>Assets\WindGird.ico</ApplicationIcon>`，四个图标文件都 `CopyToOutputDirectory="PreserveNewest"`。
- `MainWindow.xaml.cs` 构造函数里的 `TrySetWindowIcon()`：未打包应用不会自动带上 EXE 图标到窗口，需要 `AppWindow.SetIcon(ico 绝对路径)` 显式设一次；失败静默忽略。
- `MainWindow.xaml` 的 PaneHeader 直接放 `<Image Source="ms-appx:///Assets/WindGird-32.png" Width="32" Height="32" />`，**不加背景色块**——图标本身透明，套一层深色圆角底会把它变成"贴纸"。

> 主题默认值已改为 `Dark`（`AppSettings.Theme`）。这套图标的扫描光带是纯白，浅色主题下白线会消失、三根栅栏看起来像三个引号；深色主题下才是设计原本的样子。设置页仍可切回 Light / System。


## 14. 托盘常驻与验证超时（本轮修正）

### 问题
1. 安全桌面验证的窗口"刚出现就没了"，导致根本没法完成验证、也就关不掉程序。
2. 关窗口 = 退进程。窗口一关，防护就停了，也不在任务栏留任何入口。

### 改法

**托盘常驻（`Services/Tray/TrayIcon.cs`）**

- 纯 Win32 `Shell_NotifyIcon`，不引入 WinForms：`RegisterClassExW` + `CreateWindowExW`（父窗口传 `HWND_MESSAGE = -3`，消息专用窗口，不进任务栏和 Alt-Tab）+ 自建消息循环。
- 整个托盘跑在独立 STA 线程上，不和 WinUI 的消息泵抢消息；菜单回调通过 `MainWindow.DispatcherQueue.TryEnqueue` 回到 UI 线程。
- 右键菜单：`打开主窗口` / `退出 WindGird…`；左键单击或双击也能唤回窗口。
- 关窗口不再退进程：`AppWindow.Closing` 里 `args.Cancel = true` + `AppWindow.Hide()`，进程和防护都留着。
- 真正退出只有两条路：托盘菜单的「退出」、左侧导航的「退出」，两条都要过人工验证。
- 图标用 `Assets\WindGird.ico`，`LoadImageW` 必须声明 `CharSet = CharSet.Unicode`——默认 Ansi 会把 Unicode 路径按 ANSI 传进去，返回 0、托盘变空白（本轮踩过，日志里能看到 `iconHandle=0`）。
- 诊断日志：`%LOCALAPPDATA%\WindGird\tray.log`，记录 `NIM_ADD ok=…`、图标句柄与窗口句柄。

**验证窗口不再"3 秒消失"**

- 默认超时 90 秒 → **300 秒**（5 分钟），倒计时超过 1 分钟时显示成「x 分 y 秒」。
- `WM_CLOSE` 一律不认：Alt+F4、taskkill、其它进程发的关闭请求都被吞掉，只有 Esc 是明确的取消。
- 早退兜底：如果验证窗口存活不到 4 秒就被外力干掉，且不是用户主动取消，结果判为 `Unavailable` 而不是 `Cancelled`，自动退回应用内对话框继续验证——不会再出现"被莫名取消、操作做不了"。
- 应用内降级对话框本身没有超时，只有点「确认 / 取消」才结束。


## 15. 安全桌面到底是不是"新桌面"

### 实测结论
在本机（DESKTOP-P3D86U1，Win11，本地控制台会话）实测：

```
open input desktop = 2112   err=0
current input desktop name = Default
create desktop = 2096       err=0
switch to probe desktop = True   err=1400   ← SwitchDesktop 成功
switch back = True               err=5
```

`SwitchDesktop` 返回 TRUE，切过去的那 1.5 秒里 Default 桌面整体不可见（屏幕上没有任务栏、没有任何原来的窗口，只有一个空桌面）。所以它**不是"在原桌面上盖了个窗口"**，而是一个真正独立的 desktop 对象，兄弟关系与 `Default` 平级，同属 `WinSta0`。

### 但它不是"安全边界"，这点必须说清楚

`CreateDesktop` 建出来的桌面，默认 DACL 来自当前用户的令牌，所以：

1. **同用户、同会话的进程可以 `EnumDesktops(WinSta0)` 看到它**（名字是 `WindGirdGate_xxxxxxxx`），可以 `OpenDesktop` 后 `SwitchDesktop` 切过去，也可以直接切回 `Default`。
2. 也就是说它挡得住"随手点别的窗口""误操作""录屏软件顺手截屏"，挡不住专门写来对付你的同权限程序。
3. 真正的安全桌面是 `WinSta0\Winlogon`（UAC 提权、Ctrl+Alt+Del 用的那个），只有 SYSTEM / LogonUI 能切过去，普通进程**永远**拿不到——除非写驱动或做 SYSTEM 服务，那已经超出"一个扫描器"的合理权限范围了。
4. `WDA_EXCLUDEFROMCAPTURE` 是 DWM 层面的：常规截图 API（PrintScreen、截图工具、Win+Shift+S、大部分录屏）拿到黑块，但 DXGI 桌面复制、远程会话影子、以及"拿手机拍屏幕"绕得过去。

### 本轮补的防抢占（`KeepOnTop`）
定时器每 500ms 检查一次前台窗口：

- 前台窗口不是验证窗口 → 说明输入桌面被切走或焦点被抢，立刻 `SwitchDesktop(验证桌面)` 抢回桌面，`SetWindowPos(HWND_TOPMOST)` + `SetForegroundWindow` + `SetFocus` 抢回焦点；
- 窗口本身加了 `WS_EX_TOPMOST`。

这能挡住"用户或别的程序顺手切回 Default / 弹窗抢焦点"，但挡不住同权限进程的定向攻击——那是内核驱动或独立会话才能解决的层，本文档不假装做到了。

## 15. 文件系统实时防护（无内核驱动）

**先说天花板**：没有驱动就拿不到「文件写之前」的拦截点。驱动能在 CreateFile/写入完成前拦下并拒绝，
用户态只能在内核回调里**看到事件**，等文件已经落盘再动手。所以本模块的定位是
「落地即检测、命中即隔离」，不是「写入即阻断」。这个差别不是实现取舍，是内核态之外无法跨越的边界。

在这个前提下，用的是 Windows 上最接近驱动的一套东西：

| 环节 | 做法 | 为什么这么选 |
| --- | --- | --- |
| 事件源 | `FileSystemWatcher` → `ReadDirectoryChangesW` | 内核直接回调，事件驱动，不像轮询那样吃 CPU；比轮询漏得少、比 USN 日志门槛低 |
| 缓冲 | `InternalBufferSize = 64KB` | 默认 8KB 在高频写入下几秒就溢出丢事件 |
| 溢出兜底 | `Error` 事件 → 补扫该目录最近 10 分钟的 PE | 内核丢事件后不再静默漏检 |
| 写入合并 | 同路径 1.5 秒内多次事件只处理最后一次 | 否则边写边扫，读到半截 PE，特征全是错的 |
| 句柄等待 | `FileShare.None` 探测，最多重试 16×250ms | 拿到独占说明写完了 |
| 并发 | 2 个 worker + 有界去重集合 | 磁盘与 ONNX 推理都不被单文件卡住 |
| 判定 | `LocalScanner`（1537 维特征 → Availtr V3.1-Ultra） | 与手动扫描完全同一条链路，同一个阈值 |
| 处置 | `QuarantineStore`：随机覆写原文 → 删原文件 → AES-256-GCM 加密入库 | 原件不残留，隔离区里也是密文 |
| 留痕 | `AuditLog` 哈希链 + 托盘气泡 | 事后可查、当场可感 |

监听范围（普通权限能挂、且是恶意程序真正的落脚点）：桌面、文档、下载、`%TEMP%`、
当前用户启动项、公共启动项。共 6 个（桌面去重后）。

**为什么不去挂整个 C 盘**：那需要卷句柄 + USN 变更日志（管理员权限），而且模型对系统目录
里大量已签名的微软组件做推理纯属浪费。要全卷覆盖，得走服务端 + `FSCTL_READ_USN_JOURNAL`，
属于下一层的事，不在用户态单进程的能力范围内。

**默认状态**：随程序启动自动开启，可在「设置 → 安全与隔离 → 文件系统实时防护」里关掉。
关闭即摘掉全部 watcher，不残留句柄。

**实测记录（本机）**：

1. 启动后审计日志出现 `realtime/start roots=6`；
2. 往下载目录丢一个 `notepad.exe` 副本 → 1.5 秒后 `realtime/allow ... score=0.0023`（放行并留痕）；
3. 用测试开关强制走恶意分支 → 源文件被删除、`quarantine\files\*.wgq` 出现、
   审计同时记 `quarantine/...` 与 `realtime/quarantine`，托盘弹气泡。

第 3 步的强制开关只在验证时临时存在，已从代码里移除，正式构建里没有后门开关。

## 16. 「安全桌面」到底是不是真的

**是真的独立桌面对象，但不是 Winlogon 那个受保护桌面。**两件事分开说：

**已证实的部分**：`CreateDesktopW` 返回独立 `HDESK`，`EnumDesktopsW` 在 `WinSta0` 窗口站里
从 2 个（`Default`、`Winlogon`）变成 3 个，新桌面名是我们生成的。窗口建在新桌面上，
`SwitchDesktop` 后输入焦点整块切走——别的窗口收不到键鼠，因为它根本不在当前输入桌面上。
这不是「在 Default 桌面上开个全屏窗口」，后者随便一个 `SetForegroundWindow` 就能压住。

**必须承认的边界**：它和 `Default` 同属当前登录会话、同一窗口站、同一用户。
同用户的其它进程理论上仍可 `EnumDesktops` 找到它、`SwitchDesktop` 切回去、或往里面注入。
Winlogon 那个安全桌面之所以安全，是因为它在**另一个窗口站**、且由 SYSTEM 拥有。

所以真正的防护强度来自三层叠加，而不是「桌面」两个字：

1. 输入桌面切换 —— 挡住绝大多数伪造点击/按键的钓鱼；
2. `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` —— 常规截屏拿到的是纯黑；
3. 危险动作的最终裁决在服务端 HMAC 票据，客户端被绕过也换不到票据。

要做到「同用户进程也切不回来、注入不进去」，只有两条路：内核驱动，或者把自己做成
Winlogon 级凭据提供程序。前者的代价是签名与蓝屏风险，后者是另一个产品形态。
本工程选择把边界写清楚，而不是把「安全桌面」吹成不可攻破。

---

## 17. 发布者签名信任（替代路径白名单）

### 17.1 为什么废掉路径白名单

早期为了让实时防护不把自己的构建产物当成病毒，`IsExcluded` 里放行了 `\obj\`、`\bin\`
和程序自身目录。这是一个可以被任何人利用的免检通道：病毒只要把自己释放到 `obj\` 下，
就自动获得"不送模型、直接放行"的待遇，人机验证形同虚设。

结论：**目录名不是身份**。放行必须基于密码学凭据。

### 17.2 现在的判定

`Services\Security\AuthenticodeTrust.cs` 同时做两步，两步都过才放行：

1. `WinVerifyTrust` + `WINTRUST_ACTION_GENERIC_VERIFY_V2` 验 PE 的 Authenticode 签名与文件哈希。
   接受 `0` 和 `0x800B0109`（签名有效、根证书不在系统信任列表，自签证书必然如此）；
   其他错误码一律拒绝，例如篡改后是 `0x80096010`（TRUST_E_BAD_DIGEST）。
2. 用 `X509Certificate.CreateFromSignedFile` 取出实际签名证书，比对配置里钉死的指纹。

只做第 1 步是不够的——任何人拿自己的证书签一个木马，签名都"有效"。
只做第 2 步也不够——那只是读证书字段，不校验文件内容。
两步合起来才是"这个文件确实由我们签的、且签完之后没被改过"。

钉死的指纹在 `AppSettings.TrustedPublisherThumbprint`，默认值
`CBEA3F2C824671AB848A02ABDDF04EB26DE7BA29`（CN=WindGird, O=Arisx Studio, S=Heilongjiang,
L=Harbin, C=CN，RSA 3072，SHA-256，有效期 10 年）。

### 17.3 签名证书与流水线

- `tools\make-cert.ps1`：用 .NET `CertificateRequest` 生成自签代码签名证书，导出
  `signing\WindGird.pfx`（含私钥，密码在脚本里）与 `signing\WindGird.cer`。
  不走 OpenSSL、不需要管理员、不联网。
- `tools\sign-output.ps1 -Path <目录> [-Recurse]`：给 `WindGird*.exe/dll` 打签名，
  已签且指纹一致的文件跳过。
- `WindGird.UI.csproj` 的 `SignWindGirdOutputs` 目标在 `Build` 之后自动调用上面两个目录
  （`bin\` 与 `obj\...\win-x64`）。obj 也要签，是因为中间程序集没签名会被模型判成 0.9995
  并真的隔离——这是自伤，不是安全。

私钥保护：把 PFX 和密码放在仓库里，等于把通行证的钥匙放在明处，谁拿到谁签的程序都会被信任。
本机自用可以，**对外分发前必须把私钥移出仓库，或改用 CA / 云签名**。

### 17.4 实测记录

| 场景 | 审计结果 | 结论 |
|---|---|---|
| 自家签名 `WindGird.dll` | `trust/signed-by-pinned-publisher True` → `realtime/trusted-publisher True` | 跳过模型，放行 |
| 签名后改 1 字节 | `trust/signature False hr=0x80096010` → `realtime/allow score=0.6919` | 签名失效，回落模型 |
| 他人证书签同一 dll | `trust/signed-by-other-publisher False signer=CN=SomeoneElse` → `realtime/allow score=0.6828` | 不认，回落模型 |
| 无签名 `notepad.exe` | `trust/signature False hr=0x800B0100` → `realtime/allow score=0.0023` | 正常判定 |
| `obj\...\ref\` 内新建签名副本 | `realtime/trusted-publisher True` | 同一目录内签名与未签名区别对待，证明不按路径 |

### 17.5 配套的几处改动

- `LocalScanner.ScanFileAsync` 命中签名信任时直接返回 `verdict="trusted"`，`Score=0`，
  并在 `Note` 里写明"由受信任发布者签名，已跳过模型判定"，不伪装成模型判安全。
- 扫描页结果卡显示"✔ 信任 · 发布者签名"；历史页 `trusted` 用中性色，分数列显示"签名放行"。
- 设置页「安全与隔离」新增「发布者签名信任」开关与明细（证书主体、指纹、累计放行/他人签名/
  无签名计数、本程序自身校验结果），旁边是「重新校验签名」按钮。
- 启动时 `SelfSignatureCheck()` 自检一次：签名无效或指纹不符会弹托盘气泡并写
  `trust/startup-self-check` 审计。只警告不阻断，避免把正常使用挡在门外。
- 托盘右键新增「暂停实时防护 15 分钟 / 立即恢复」：暂停会 `RealtimeGuard.Stop()` 并起一个
  定时器，到点自动 `Start()`；设置里显式关掉实时防护时，暂停到期不会偷偷打开。
  实测：`realtime/stop` → `realtime/paused` → `realtime/start` → `realtime/resumed`，
  6 秒的探针在 6 秒后准时恢复。

### 17.6 还没做的

- 根证书没有导入「受信任的根证书颁发机构」（那一步会弹安全确认框，还需要管理员权限）。
  程序内用指纹钉死兜住了，但资源管理器属性页仍显示"未知发布者"。
- 签名放进流程只覆盖 `WindGird*` 前缀的产物；第三方依赖（ONNX Runtime、Windows App SDK 的 DLL）
  不签也不该签，它们靠模型与哈希信任区管。

## 18. 本次新增（右键菜单 / 单实例 / 审计链 / 验证窗口外观）

| 项 | 落地位置 | 说明 |
| --- | --- | --- |
| 资源管理器右键扫描 | `Services/ShellIntegration.cs` | 只写 `HKCU\Software\Classes\*\shell\WindGird.Scan` 与 `...\Directory\shell\WindGird.Scan`，命令是 `WindGird.exe --scan "%1"`。设置页一键加入/移除，也可 `--shell-register` / `--shell-unregister` 静默执行。不写 HKLM、不要管理员、不改文件关联 |
| 单实例 + 请求转发 | `Services/SingleInstance.cs` | 命名互斥体 `Local\WindGird.Plus.Single` + 命名管道 `WindGird.Plus.Request`。第二次启动（含右键扫描、双击图标）不会再多开一套托盘与实时防护监听，而是把 `scan\|路径` 或 `show` 交给已运行的实例，自己退出 |
| 审计链跨启动续接 | `Services/AuditLog.cs` | 以前 `prev` 每次都从 64 个 0 起头：程序重启一次链就断一次，"删掉上次运行的尾巴"根本看不出来。现在第一次写入前先读日志最后一条的 `hash`，接着往下写 |
| 审计链校验 | `Services/AuditLog.cs` + 设置页按钮 | 逐条比对 `prev` 是否等于上一条 `hash`，断在第几行直接报出来。只能抓"删中间几条 / 调换顺序"，抓不出"整份重造后重算"——这点在对话框里也写明了 |
| 验证窗口外观 | `Services/Security/SecureDesktopGate.cs` | GDI 自绘改为跟随系统浅色/深色：浅色 `#F4F6F8` 底 + 白色圆角卡片 + 四边等距柔和投影 + 蓝色 6 位码 + 剩余次数圆点 + 底部时间进度条；输错整排输入框转红 |
| 独立桌面开关入口 | `Views/SettingsPage.xaml` + `ViewModels/SettingsViewModel.cs` | 「安全与隔离」卡片里新增开关，文案写清两种模式的真实差别；点「保存设置」才落盘，避免误触 |

**审计日志的历史数据**：`%LOCALAPPDATA%\WindGird\audit.log` 里 2026-12-11 之前的记录，是旧版本"每次启动从全 0 起头"写下的，所以「校验审计链」会在很早的行上报断链；那批断链是已知的历史问题，不是这次的改动引入的。新写入的记录从此刻起是连续的。

## 19. 安装程序（WinUI 3 版 WindGirdSetup.exe）

工程在 `Installer/`，产物在 `dist/setup/`。构建：`pwsh tools/build-setup.ps1`（全套）或
`pwsh tools/build-setup.ps1 -SkipAppPublish -SkipCompress`（只改 UI 时复用旧载荷）。

### 19.1 它做了什么

1. 读出自己尾部内嵌的 `payload.7z`（自定义尾标记 `WGSETUP1` + 8 字节长度），切到临时目录；
2. 用内嵌的 `7z.exe` / `7z.dll` 解压（目标机不需要装 7-Zip）；
3. 把 `signing/WindGird.cer` 装进 **LocalMachine\Root（受信任的根证书颁发机构）**，装过就跳过；
4. 杀掉旧版 `WindGird` 进程，把 457 个文件铺到安装目录；
5. 建桌面 / 开始菜单快捷方式（提权时写「所有用户」开始菜单，非提权写当前用户）；
6. 写 `HKCU` 右键菜单项；完成。

### 19.2 压缩

`7z a -t7z -mx=9 -m0=BCJ2 -m1=LZMA2:d=256m -m2=LZMA2:d=64m -m3=LZMA2:d=64m -mb0:1 -mb0s1:2 -mb0s2:3 -ms=on -mmt=on`

180.3 MB / 457 文件 → **48.6 MB**（26.9%）。BCJ2 对 x64 可执行文件效果好，代价是解压时 4 个流要并行重组，
所以解压耗时比纯 LZMA2 略高，换来的是体积少了近一成。

### 19.3 提权

manifest 是 `asInvoker`（窗口秒开、目录可先改）。点「开始安装」时若勾了装证书且当前非管理员，
会先弹说明框，再用 `runas` 带 `--resume --dir ... [--no-cert|--no-desk|--no-menu]` 重启自己，
新实例窗口一显示就自动接着装，不需要再点第二次。

### 19.4 命令行

| 参数 | 作用 |
| --- | --- |
| `--verify` | 只验证载荷能否解开（免管理员），打印载荷大小、文件数、主程序/证书/模型是否在位 |
| `--silent [--dir 路径] [--no-cert] [--no-desk] [--no-menu] [--launch]` | 静默安装 |
| `--uninstall [--dir 路径]` | 卸载（删文件、快捷方式、右键菜单，证书默认保留并提示） |
| `--help` | 帮助 |

命令行日志写在 `%TEMP%\WindGirdSetup-cli.log`。

### 19.5 界面

窗口 940×654（展开日志时长到 846）。顶部透明底图标（不套色块）+ 标题 + 版本徽标，
中间安装位置卡、进度卡（状态行 + 6px 进度条 + 四个阶段胶囊）、可展开的深色日志、底部操作区。
动效全部是 Fluent 原生能力：`EntranceThemeTransition` 错峰入场、进度条 `DoubleAnimation` 平滑推进、
阶段完成时 `BackEase` 弹一下、成功对勾 0→1 缩放、安装中 `ProgressRing` 常转、窗口随日志展开/收起长高变矮。

### 19.6 已知限制

- WinUI 3 自包含不能 `PublishSingleFile`，所以交付形态是 `dist/setup/` 整个目录（210.6 MB / 442 文件），
  其中 `WindGirdSetup.exe` 49.2 MB 内含载荷，其余是 .NET / Windows App SDK 运行时。
- 装 LocalMachine 根证书必须提权；不提权时勾选项请取消，签名信任校验会受影响但不影响扫描。

## 20. 单文件安装器的载荷改成"单层"（2026-12-15）

### 问题

原来的打包是**两层压缩**：主程序 180 MB 先压成 `payload.7z`（约 49 MB）塞进安装器 exe 的尾部，
再把整个安装器目录（212 MB）压一遍给引导器。外层那 49 MB 已经是压缩过的随机数据，**一点也压不动**，
等于白背 49 MB 死重。所以单文件 exe 一直卡在 159 MB。

### 改法

改成**一层**：引导器里放的就是最终要落盘的三个目录，安装器本体不再自带载荷。

```
载荷（merged）
├── app\        主程序 + .NET/WinAppSDK 运行时（180 MB）
├── cert\       根证书（1 KB）
└── installer\  安装向导本体，只剩 0.7 MB（旧版是 49.2 MB）
```

引导器解包后启动 `installer\WindGirdSetup.exe --payload-dir <解包目录>`，
安装器发现文件已经在本地，直接跳过"切载荷 + 再解一遍"，省掉一次 180 MB 的重复解压。

- `Payload.ExternalStage` / `Payload.HasExternalStage`：外部目录模式的开关
- `SetupEngine.RunAsync`：`stage` 优先取外部目录，取不到才走原来的内嵌/追加载荷
- `Program.Main`：解析 `--payload-dir`，GUI 与 `--silent` 两条路径共用
- `Boot\Program.cs`：解到 `%TEMP%\WindGirdSetup\payload`，再带参启动安装器

### 效果（实测）

| 项目 | 旧（双层） | 新（单层） |
|---|---|---|
| 载荷原始大小 | 212 MB | 342 MB |
| 压缩后载荷 | 88.40 MB | **50.64 MB** |
| 单文件 exe | 159.55 MB | **121.82 MB** |

为什么原始更大反而压得更小：`app\` 和 `installer\` 里各有一整套 .NET 运行时，
两层压缩时它们被隔在两个包外，solid 压缩吃不到这份重复；合并成一层后直接去重。

单加的 BCJ2 预滤波收益极小（外层 88.40 → 88.37 MB，内层 51.09 → 51.04 MB），
真正的收益全部来自"取消双层"这件事。

### 为什么压缩要在云主机做

载荷 342 MB，LZMA2 `d=192m` 单线程要 2 GB 上下内存。本机 8 GB 总内存、可用常年只有 0.6 GB，
`d=96m` 就已经 OOM 过两次；云主机 10 TB 磁盘可以随便跑，压 342 MB 约 170 秒。

复现流程：

```powershell
# 1) 发布不带载荷的安装器本体（约 0.7 MB）
dotnet publish Installer\WindGird.Setup.csproj -c Release -r win-x64 --self-contained true `
  -p:WindowsAppSDKSelfContained=true -o dist\setup-nopayload

# 2) 组装单层载荷目录 dist\merged
powershell -File tools\build-merged.ps1

# 3) 传到云主机压缩（BCJ2 + LZMA2:d=192m + 固实）
#    7z a -t7z -m0=BCJ2 -m1=LZMA2:d=192m -m2=LZMA2:d=64m -m3=LZMA2:d=64m `
#       -mb0:1 -mb0s1:2 -mb0s2:3 -ms=on -mmt=1 -mx=9 merged.7z ./merged/*

# 4) 取回 merged.7z 并生成单文件 exe
powershell -File tools\make-single.ps1 -Archive <merged.7z>
```

`make-single.ps1` 会先体检载荷：必须是 `app\` + `cert\` + `installer\` 结构，
且 `installer\WindGirdSetup.exe` 必须小于 5 MB（防止又退回双层）。

### 踩过的坑

- **改了代码只换 exe 不换 dll**：安装器是 `WindGirdSetup.exe`（宿主）+ `WindGirdSetup.dll`（真身）两个文件，
  只替换 exe 会得到"新版宿主跑旧版程序集"，表现是 `--payload-dir` 完全不生效、报"既没有尾部载荷，
  也没有内嵌载荷"，退出码 `0xE0434352`。改完 `Payload`/`SetupEngine`/`Cli` 必须整目录重新 publish。
- **`Boot\` 会被安装器工程的默认 glob 卷进来**：那是个 WinForms 工程，混进 WinUI 工程会报
  `System.Windows.Forms` 找不到。已在 `WindGird.Setup.csproj` 里 `Compile/None/Page/ApplicationDefinition/
  EmbeddedResource Remove="Boot\**"` 排除。
- **`--verify` 不带 `--payload-dir` 会直接崩**（`Cli.Run` 只有 try/finally 没有 catch），
  单独发布安装器本体时这是预期行为，不是坏包。

---

## 21. 主程序 2.1 功能升级（2026-12-16）

### 新增功能
- **概览页（默认首页）**：`Views/OverviewPage.xaml` + `ViewModels/OverviewViewModel.cs`。展示实时防护状态、当前模型 / 推理强度 / 阈值、深度检测开关状态、隔离区 / 信任区 / 历史 / 累计威胁四个统计卡、最近 7 条扫描记录，并提供智能扫描 / 全盘扫描 / 自定义扫描 / 设置 / 历史快捷入口。
- **扫描页多模式**（`Views/ScanPage.xaml`、`ViewModels/ScanViewModel.cs`）：
  - 智能扫描：`System32`、`SysWOW64`、`drivers`、`Windows\Temp`、用户 / 公共启动项、桌面、下载。
  - 全盘扫描：所有本地固定盘；自动跳过 `$Recycle.Bin`、`System Volume Information`、`WinSxS`、`$WinREAgent`、`Config.Msi`。
  - 分区扫描：多选磁盘分区（全选 / 清空）。
  - 自定义扫描：多选文件 / 文件夹，支持拖放；单文件扫描列出全部结果，目录扫描只列命中与可疑项。
- **多线程扫描引擎**（`Services/Engine/ScanEngine.cs`）：生产者枚举 → 有界 Channel → N 个工作线程并行分析；进度（文件数 / 威胁 / 可疑 / 速度 / 当前文件）约 120ms 节流刷新；支持取消。
- **模型选择 + 推理强度**：`Services/Engine/ModelCatalog.cs`。可选 `Availtr V3.2-Ultra`（默认，阈值 0.90）与 `Availtr V3.1-Ultra`（阈值自动切到 0.994091）；强度分轻量（1–2 线程，仅 PE 推理）/ 均衡（2–8 线程，启用解包 + 叠加 + 熵值，解包 1 层）/ 深度（全核，解包嵌套 2 层，解包上限 1GB）。扫描页与设置页均可切换、实时显示描述与使用建议，并写入 `settings.json`。
- **实时推理日志**：默认开启，扫描页右侧 350px 栏逐条显示 `时间 · 类型 · 文件名 · score/判定 · 耗时`；顶部「隐藏日志 / 显示日志」可即时开关，设置页也有开关。日志最多保留最近 400 条。
- **内嵌 7-Zip 解包扫描**（`Services/Engine/ArchiveScanner.cs`）：`Assets/7z.exe + 7z.dll` 随程序输出；先 `l -slt` 检查加密与体积（防压缩炸弹），再 `x` 解包到 `%TEMP%\WindGird\unpack\<guid>`，递归扫描包内 PE / 文档 / 嵌套压缩包，用完即删。
- **数据叠加扫描**（`Services/Engine/OverlayAnalyzer.cs`）：按格式解析真实逻辑结尾（JPEG 标记链、PNG IEND、GIF、BMP、WebP、PDF `%%EOF`、OOXML EOCD），检测尾部附加数据；在叠加区搜索结构合法的 PE（`MZ` + `e_lfanew` → `PE\0\0` + 可选头魔数），提取出来交给模型二次推理；检测 VBA 宏（`vbaProject.bin` / OLE 宏存储 / 宏扩展名）与 PDF 主动内容（`/JavaScript`、`/OpenAction`、`/EmbeddedFile`、`/Launch`）。
- **熵值检测**（`Services/Engine/EntropyAnalyzer.cs`）：香农熵 + 4KB/2KB 滑动窗口局部峰值；整体熵 ≥ 7.2 且 ≥30% 窗口 ≥ 7.5 判为疑似加壳 / 加密载荷；PE 高熵打标签，非 PE 未知扩展名（自定义单文件）高熵标记可疑。

### 新增设置字段（`Services/AppSettings.cs`）
`LiveLogEnabled`（默认 true）、`ModelId`（默认 v3.2）、`InferenceStrength`（0/1/2，默认 1）、`ArchiveScanEnabled`、`OverlayScanEnabled`、`EntropyCheckEnabled`（均默认 true）。

### 验证
- `tools/scan-harness`（独立控制台冒烟工程，不参与主程序编译）：28 项断言全部 PASS，覆盖熵值、JPEG 尾部内嵌 PE、目录多线程扫描、宏文档、PDF 主动内容、高熵文件、压缩包解包（均衡 1 层 / 深度 2 层）、内嵌 PE 达阈值判恶意并写历史、V3.1/V3.2 模型切换、7z 内核可用。
- UI 烟雾测试（临时环境变量触发，已从发布代码移除）：六个页面全部成功实例化；扫描页驱动真实单文件扫描成功（结果 1 条、日志 1 条）；模型 / 强度切换刷新模型状态成功。

---

## 22. 沙箱检测（2026-12-16）

### 工作流程
当 **AI 模型未命中（判为干净）**，但以下任一启发式引擎判定可疑时，自动移交沙箱复核，由沙箱结果决定最终判定与是否隔离：
- 熵值引擎（PE 高熵 / 加壳特征，`EntropyAnalyzer`）
- 高危 API 字符串检测（`Services/Engine/ApiStringAnalyzer.cs`）
- 数据叠加文件检测（`OverlayAnalyzer`：尾部附加数据、内嵌 PE、VBA 宏、PDF 主动内容）
- 压缩包内嵌 PE 与文档内嵌 PE 同样接入

### 高危 API 字符串检测（`ApiStringAnalyzer`）
- 从数据前 16MB 提取 ASCII 与 UTF-16LE 字符串，按「完整 token + 子串」两类规则匹配；覆盖进程注入（VirtualAllocEx / WriteProcessMemory / CreateRemoteThread / NtCreateThreadEx / SetThreadContext 等）、反沙箱（SbieDll / VBoxService / vmwaretray 等）、自启动（CurrentVersion\Run / CreateService / schtasks）、下载执行（URLDownloadToFile / WinExec）、窃密（SetWindowsHookEx / GetAsyncKeyState）、勒索破坏命令（vssadmin / delete shadows / wbadmin / bcdedit）、可疑命令行（powershell -enc / mshta / certutil -urlcache / bitsadmin 等）、Office 宏关键字（AutoOpen / Document_Open / Workbook_Open / WScript.Shell / ADODB.Stream 等）。
- 常见导入（IsDebuggerPresent、CreateProcess、RegSetValueEx、ShellExecute、FindFirstFile 等）权重为 0，仅参与组合判断，避免大面积误报；组合信号：进程注入链 +10、键盘钩子 +8、下载并执行 +8、注册表/服务持久化 +6、批量加密特征 +8、宏自动执行 +10。单项累计 ≥12 分判可疑。在 400 个 System32 EXE / 400 个 DLL 样本上误报率约 2% / 1.5%，且沙箱复核为干净后最终判干净。

### 沙箱服务（`Services/Engine/SandboxService.cs`）
- **动态行为分析**（仅 x86/x64 用户态 EXE；DLL / 驱动 / 非 PE 自动走静态复核）：样本复制到 `%LOCALAPPDATA%\WindGird\Sandbox\run-<guid>`，`icacls` 标低完整性，尝试低完整性令牌（S-1-16-4096）启动；Job Object 限制（512MB 内存、12 个进程、关闭即杀、禁剪贴板/切桌面/改显示设置、低于正常优先级）；默认观察 6 秒（设置页可调 2–20 秒）。每 80ms 轮询进程树与 TCP 连接（IPv4/IPv6），结束后比对启动项目录、Run/RunOnce 注册表、沙箱目录释放文件、样本自删除。
- **评分**：可疑子进程（cmd / powershell / wscript / mshta / regsvr32 / rundll32 / certutil / bitsadmin / schtasks 等）+15，普通子进程 +6；对外连接 +20；新增自启动 +45；释放可执行文件 +15；自删除 +20。≥45 恶意、≥15 可疑。
- **静态复核**（非可执行文件 / 内嵌 PE 之外的文档）：高危 API 分数 + 高熵 +3，≥30 恶意、≥8 可疑。
- 结论回写扫描结果（`SandboxVerdict / SandboxScore / SandboxSummary`），详情区新增沙箱卡片；沙箱确认恶意时自动调用 `QuarantineStore.Quarantine` 加密移入隔离区，并写「隔离」审计日志；**位于 Windows / Program Files 系统目录内的文件、压缩包内文件、临时文件不会自动隔离**。
- 扫描摘要与审计日志增加 `sandbox=运行次数/确认恶意/自动隔离` 统计。

### 设置项
- `SandboxCheckEnabled`（默认开启，设置页「深度检测」卡片可关闭）
- `SandboxTimeoutSeconds`（默认 6，范围 2–20）
- 轻量推理强度（关闭深度检测）下沙箱不启用；仅实测/自定义扫描中 `EnableSandbox` 随强度生效。

### 验证
- `tools/scan-harness` 扩充至 36 项断言全部 PASS：新增沙箱专项（PDF 静态复核、标签去重、evil.jpg 内嵌 PE 动态沙箱运行 6 秒返回干净、扫描统计、正常 notepad 无 API 误报、恶意字符串命中注入链 59 分、静态沙箱判恶意、普通文本判干净）。
- `WindGird.UI.csproj` x64 Release 编译通过（0 警告 0 错误），安装包已用本轮代码重新打包。