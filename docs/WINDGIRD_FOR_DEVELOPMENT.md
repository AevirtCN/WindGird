# WindGird For Development（内核驱动 + 测试签名版）

> ⚠️ **仅限开发与测试使用**。这个版本会开启 Windows 测试签名模式（`testsigning`），用于加载
> 由自签测试证书签名的内核驱动 `WindGirdKernel.sys`。
>
> **测试模式开启时，部分游戏和程序将无法正常运行**（例如使用 Vanguard、Easy Anti-Cheat、BattlEye
> 等反作弊的游戏，以及依赖驱动签名 / 内存完整性的安全软件）；桌面右下角会出现“测试模式”水印。
> **请确认后进行安装操作！**

普通版 WindGird Plus（V1.2.0 Beta）继续提供无内核驱动的用户态实时防护，不受本开发版影响。
开发版与普通版共用同一套主程序代码与安装器代码，通过安装载荷中的 `dev-edition.txt` 标记在运行时启用开发版逻辑，
因此不会改变普通版的任何行为。

---

## 1. 它比普通版多了什么

| 组件 | 说明 |
|---|---|
| `Driver/WindGirdKernel.c` | WDM 内核驱动（无 KMDF 依赖）：`PsSetCreateProcessNotifyRoutineEx` 监听进程创建/退出，`PsSetLoadImageNotifyRoutine` 监听镜像加载；只做观测，不拦截、不修改系统行为。 |
| `WindGirdKernel.sys` | 驱动二进制，构建时用自签 **测试签名证书**（Code Signing + Kernel Mode Code Signing EKU）做 SHA-256 Authenticode 签名。 |
| 用户态接入 | `Services/Driver/WindGirdKernelClient.cs`：`KernelMonitor` 通过 IOCTL 拉取内核事件，`NtPathMapper` 把 `\Device\HarddiskVolumeX\...` 转成 Win32 路径；`RealtimeGuard` 启动时若检测到驱动设备，会把内核上报的新进程/镜像加载事件并入原有扫描队列；没有驱动时自动退回原用户态方案（普通版不受影响）。 |
| 安装程序 | 检测到 `dev-edition.txt` 后展示**红字警告**，必须勾选确认复选框才允许点“开始安装”；自动执行 `bcdedit /set testsigning on` 并注册内核驱动服务；卸载时恢复 `testsigning off`（仅当安装前为关闭）并清理驱动/证书。 |
| 构建脚本 | `tools/make-dev-cert.ps1`、`tools/build-driver.ps1`、`tools/build-dev.ps1`。 |
| CI | `.github/workflows/build-dev.yml`：在 windows-latest 上通过 NuGet 还原 WDK/SDK、编译并测试签名驱动、发布主程序/安装向导/开发版 Boot，并执行无侵入 CLI 自检（不安装驱动、不改 testsigning）。 |

### 驱动接口（`Driver/WindGirdKernelIoctl.h`，协议版本 `0x00010002`）

设备：`\Device\WindGirdKernel`（符号链接 `\DosDevices\WindGirdKernel`，SDDL 仅 SYSTEM + Administrators）。
事件结构 `WG_EVENT`（540 字节，Pack=4）：`Size, Type, ProcessId, ParentProcessId, Reserved, ImagePath[260]`。
环形缓冲区容量 512 条，写满丢最旧事件并累加 `DroppedEvents`。

| IOCTL | 功能码 | 说明 |
|---|---|---|
| `IOCTL_WG_GET_EVENTS` | `0x00226004` | 拉取事件（消费式），输入可选 `ULONG MaxEvents`，输出 `WG_EVENT[]`。 |
| `IOCTL_WG_CLEAR_EVENTS` | `0x00228008` | 清空环形缓冲区。 |
| `IOCTL_WG_GET_STATS` | `0x00220C0C` | 读取统计（总数/丢弃数/进程创建/进程退出/镜像加载/待取事件数/容量）。 |

---

## 2. 安装程序的安全护栏（防止误装导致其他软件无法运行）

安装向导（`Installer/`）在开发版路径上做了这些限制：

1. **红字警告 + 强制确认复选框**：`I am aware...` 复选框默认不勾选；未勾选时“开始安装”按钮保持禁用。
   提权重启（UAC）时通过 `--dev-confirmed` 把已确认状态带回新窗口，不会绕过确认。
2. **Secure Boot 硬阻断**：检测到 `UEFISecureBootEnabled=1` 时直接禁用安装按钮并说明原因 —— Secure Boot 开启时
   Windows 不会启用测试签名，也不会加载测试签名驱动，必须先到 BIOS/UEFI 关闭。
3. **BitLocker 二次确认**：检测到系统盘 BitLocker 开启时，点击安装会弹出二次对话框（默认按钮为“取消”），
   必须选择“我已备份恢复密钥，继续”才会继续，避免改启动配置后重启卡在恢复密钥界面。
4. **HVCI / 内存完整性提示**：开启时会明确提示测试签名驱动不会被加载，需要用户自行关闭内核隔离后重启。
5. **修改前备份**：首次安装前把 `bcdedit /enum {current} /v` 备份到
   `%ProgramData%\WindGird\bcd-before-testsigning.txt`，并记录 `testsigning` 原值到
   `%ProgramData%\WindGird\dev-state.txt`。
6. **失败自动回滚**：导入证书 → 铺驱动 → 创建服务 → `bcdedit /set testsigning on` 任一步失败，都会按相反顺序
   删除服务/驱动文件/证书，并把 `testsigning` 恢复为 off，避免出现“开了测试模式但驱动没装上”的半残状态。
7. **只在原本关闭时恢复**：卸载/回滚只会在安装前 `testsigning` 为 `off` 时执行 `bcdedit /set testsigning off`；
   如果用户本来就开着测试签名（例如装过其他测试驱动），卸载时保持原状，不会擅自关闭。
8. **静默安装护栏**：`--silent` 必须显式追加 `--accept-dev-risk`，BitLocker 开启时还要加
   `--accept-bitlocker-risk`，且开发版禁止 `--no-cert`；否则直接退出码 4 拒绝安装。
9. **仅观测的驱动**：驱动不挂文件系统回调、不做拦截，最坏情况下只是加载失败或停止工作，不会影响系统启动
   （服务启动类型为 `system`，但不是 boot-start；签名无效时系统会跳过加载，不会蓝屏）。
10. **卸载可恢复**：开始菜单卸载项 / 设置 → 应用 / `WindGirdSetup.exe --uninstall` 都会停用并删除
    `WindGirdKernel` 服务、删除 `%SystemRoot%\System32\drivers\WindGirdKernel.sys`、从本机受信任根与受信任发布者
    移除测试签名证书、恢复 `testsigning off`，并在完成提示里写明“需要重启退出测试模式”。
11. **注册表/快捷方式隔离**：开发版使用自己的卸载项键 `WindGirdForDevelopment` 与快捷方式名
    “WindGird For Development”，避免与普通版混淆。

### 安装后的手动恢复方法（万一卸载脚本不可用）

以管理员身份打开终端：

```powershell
bcdedit /set testsigning off
sc.exe stop WindGirdKernel
sc.exe delete WindGirdKernel
Remove-Item "$env:SystemRoot\System32\drivers\WindGirdKernel.sys" -Force
# 证书：certmgr.msc → 本地计算机 → 受信任的根证书颁发机构 / 受信任的发布者
#       删除 “CN=WindGird Dev Test Signing, O=Arisx Studio, C=CN”（或在管理员 PowerShell 中按指纹删除）
Remove-Item "$env:ProgramData\WindGird\dev-state.txt" -Force
```

然后**重启电脑**。如果安装时为 Secure Boot 而关闭了它，确认不再需要测试签名后再回 BIOS 重新开启。
恢复原状后，桌面“测试模式”水印会消失，游戏/反作弊应可正常运行。

---

## 3. 构建

前置（Windows 10/11 x64）：

- Visual Studio 2026（勾选“使用 C++ 的桌面开发”和单个组件里的“Windows Driver Kit”）
- WDK 与 Windows SDK 由驱动工程里的 NuGet 包 `Microsoft.Windows.WDK.x64 10.0.28000.3231` 自动提供（首次编译需联网从 nuget.org 还原，无需再单独安装 WDK MSI）
- .NET 8 SDK、7-Zip（默认 `C:\Program Files\7-Zip\7z.exe`）
- `training\checkpoints\` 下 6 个 ONNX 模型（主程序发布需要，普通版构建同样需要）
- `signing\WindGird.cer`（主程序签名证书公钥）

```powershell
# 1) 生成测试签名证书（signing\dev\，已 gitignore；已存在且未过期会复用）
pwsh -File tools\make-dev-cert.ps1

# 2) 编译并签名驱动 → Driver\build\x64\Release\WindGirdKernel.sys
pwsh -File tools\build-driver.ps1 -SkipCert

# 3) 一键出包 → dist-dev\single\WindGirdForDevelopmentSetup.exe
pwsh -File tools\build-dev.ps1
```

产物是单文件安装包；安装时需要管理员权限。静默安装示例：

```powershell
.\WindGirdForDevelopmentSetup.exe --silent --accept-dev-risk
# BitLocker 开启时还需要： --accept-bitlocker-risk
```

其他 CLI：

```powershell
.\WindGirdSetup.exe --verify --payload-dir <stage>   # 校验载荷（开发版会检查 driver 与测试证书）
.\WindGirdSetup.exe --silent --dry-run --payload-dir <stage>   # 只探测环境，不修改系统
.\WindGirdSetup.exe --uninstall [--dir <路径>]       # 命令行卸载（含恢复 testsigning）
```

> 备注：CI（`.github/workflows/build-dev.yml`）为了节省额度只做编译、签名和 CLI 护栏自检，
> 不做安装动作（不会在 runner 上改 `testsigning` / 装驱动）；完整单文件安装包需在本机运行 `tools\build-dev.ps1`。

---

## 4. 测试签名证书

- 证书主体：`CN=WindGird Dev Test Signing, O=Arisx Studio, C=CN`，RSA 3072 / SHA-256，有效期 5 年，自签根（CA=true）。
- EKU：Code Signing (`1.3.6.1.5.5.7.3.3`) + Kernel Mode Code Signing (`1.3.6.1.4.1.311.61.1.1`)。
- 私钥 `signing\dev\WindGirdDev.pfx` 与密码 `signing\dev\cert-pass.txt` **只在构建机本地**，已被 `.gitignore` 排除。
- 安装程序把公钥 `WindGirdDev.cer` 导入 `本地计算机\受信任的根证书颁发机构` 与 `本地计算机\受信任的发布者`，
  这是 `testsigning=on` 时 Windows 加载测试签名驱动的信任前提。
- 卸载时按记录下来的指纹精确移除，不会动其他证书。

---

## 5. 已知限制

- 首次安装后必须**重启**才能进入测试签名模式并加载驱动；重启前 `sc start WindGirdKernel` 会因代码完整性拒绝而失败，属于预期。
- 安装前系统已经开启测试签名时，安装程序会尝试立即 `sc start` 加载驱动；加载成功则无需重启。
- 主程序界面显示 WindGird For Development 1.4.1（与普通版共用同一套主程序代码）；是否接入内核事件由驱动设备是否存在决定，无需手动切换。
- 驱动只上报事件、不拦截。若后续要做“写入前拦截”，需要改成 minifilter 并在测试机上单独评估稳定性。
- 构建机（非测试机）上 `signtool verify /pa` 可能因当前用户商店未信任测试证书而报不受信任，这是提示性的；
  安装程序负责把证书导入 LocalMachine 商店。