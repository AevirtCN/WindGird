using Microsoft.UI.Xaml;
using WindGird.UI.Services;
using WindGird.UI.Services.Wpf;
using WindGird.UI.Services.Realtime;
using WindGird.UI.Services.Tray;

namespace WindGird.UI;

public partial class App : Application
{
    /// <summary>全局主窗口引用：FileOpenPicker 需要它的 HWND，页面间跳转也要用到。</summary>
    public static MainWindow MainWindow { get; private set; } = null!;

    /// <summary>
    /// 启动参数 <c>--scan "&lt;路径&gt;"</c> 带进来的待扫路径。
    /// 由主窗口在导航到扫描页时取走并清空，避免每次切页都重复触发。
    /// </summary>
    public static string? PendingScanPath { get; set; }

    /// <summary>右键菜单“用 WindGird 沙箱打开”/ 下载预检带进来的待复核路径。</summary>
    public static string? PendingSandboxPath { get; set; }

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) =>
        {
            try
            {
                var dir = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WindGird");
                System.IO.Directory.CreateDirectory(dir);
                System.IO.File.AppendAllText(System.IO.Path.Combine(dir, "crash.log"),
                    $"[{DateTimeOffset.Now:O}] {e.Message}\r\n{e.Exception}\r\n\r\n");
            }
            catch { }
        };
    }

    /// <summary>校验自身签名；失败只警告不退出，避免把正常使用挡在门外。</summary>
    private static void SelfSignatureCheck()
    {
        try
        {
            var pin = Services.AppSettings.Current.TrustedPublisherThumbprint;
            var self = System.IO.Path.Combine(AppContext.BaseDirectory, "WindGird.dll");
            var info = Services.Security.AuthenticodeTrust.Describe(self, pin);

            Services.AuditLog.Write("trust", "startup-self-check", info.Pinned,
                $"signed={info.Signed} pinned={info.Pinned} thumb={info.Thumbprint}");

            if (!info.Pinned)
            {
                TrayLifecycle.Balloon("签名校验未通过",
                    info.Signed
                        ? "本程序签名有效，但证书指纹与配置不一致，可能被替换过。"
                        : "本程序没有有效签名，可能被替换或篡改。",
                    true);
            }
        }
        catch
        {
            // 自检失败不影响启动
        }
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        var argv = Environment.GetCommandLineArgs().Skip(1).ToArray();

        // 急救入口：--gate-rescue
        // 用在"点完危险操作之后屏幕一片空白、什么都点不了"的现场：
        // 把残留的 WindGird 全部结束（它们的 KeepOnTop 会不停把桌面抢回门后），
        // 再反复切回 Default，清掉 gate.lock，然后立刻退出。不建窗口、不加载模型。
        if (argv.Length >= 1 && string.Equals(argv[0], "--gate-rescue", StringComparison.OrdinalIgnoreCase))
        {
            Services.Security.GateSentinel.RescueNow();
            Exit();
            return;
        }

        // 自检入口：--gate-selftest
        // 跑一遍完整的"门桌面 → 20 秒无人输入 → 自动降级遮罩 → 超时 → 回 Default"链路，
        // 用来验证"点完危险操作被锁在白屏里"这个问题真的修好了。跑完立刻退出。
        if (argv.Length >= 1 && string.Equals(argv[0], "--gate-selftest", StringComparison.OrdinalIgnoreCase))
        {
            // 把"无输入判定"压到 5 秒，超时 8 秒，整条链路十几秒就能验完
            Environment.SetEnvironmentVariable("WINDGIRD_GATE_SILENT_SEC", "5");
            var outcome = Services.Security.SecureDesktopGate
                .ConfirmAsync("安全桌面自检", "这是一次自动自检，8 秒后自动结束，不需要输入。",
                    TimeSpan.FromSeconds(8), 3)
                .GetAwaiter().GetResult();
            Services.AuditLog.Write("gate", "selftest", true,
                $"outcome={outcome} inputDesktop={Services.Security.SecureDesktopGate.CurrentInputDesktopName()}");
            Exit();
            return;
        }

        // 右键菜单的静默开关，给脚本 / 部署用，不建窗口、不加载模型：
        //   WindGird.exe --shell-register     加入“用 WindGird 扫描”
        //   WindGird.exe --shell-unregister   移除
        if (argv.Length >= 1)
        {
            var verb = argv[0];
            if (string.Equals(verb, "--shell-register", StringComparison.OrdinalIgnoreCase)
                || string.Equals(verb, "--shell-unregister", StringComparison.OrdinalIgnoreCase))
            {
                // 注意用全等而不是 EndsWith("register")：--shell-unregister 也以 register 结尾
                var register = string.Equals(verb, "--shell-register", StringComparison.OrdinalIgnoreCase);
                try
                {
                    if (register)
                    {
                        Services.ShellIntegration.Register();
                    }
                    else
                    {
                        Services.ShellIntegration.Unregister();
                    }

                    Services.AuditLog.Write("shell", "cli", true, register ? "register" : "unregister");
                }
                catch (Exception ex)
                {
                    Services.AuditLog.Write("shell", "cli", false, ex.Message);
                }

                Exit();
                return;
            }
        }

        // 看门进程：上一次安全桌面没正常收场（主进程崩了 / 被杀了），由它把输入桌面切回去。
        // 必须在建任何窗口之前处理，处理完直接退出。
        if (Services.Security.GateSentinel.TryRunAsRecovery(argv))
        {
            Exit();
            return;
        }

        // 资源管理器右键菜单 / 命令行：--scan "<路径>"
        // 路径原样交给扫描页，命令行里不做任何解析和拼接。
        string? startupScan = null;
        string? startupSandbox = null;
        string? startupNavigate = null;
        for (var i = 0; i < argv.Length - 1; i++)
        {
            if (string.Equals(argv[i], "--scan", StringComparison.OrdinalIgnoreCase))
            {
                startupScan = argv[i + 1];
            }
            else if (string.Equals(argv[i], "--sandbox", StringComparison.OrdinalIgnoreCase))
            {
                startupSandbox = argv[i + 1];
            }
            else if (string.Equals(argv[i], "--navigate", StringComparison.OrdinalIgnoreCase))
            {
                startupNavigate = argv[i + 1];
            }
        }

        // 单实例：已经有 WindGird 在跑就把请求转过去（扫这个路径 / 沙箱打开 / 把窗口叫出来），自己退出。
        // 不拦的话，第二次启动会多一份托盘图标和一套实时防护监听，两套抢文件句柄。
        if (!Services.SingleInstance.TryAcquire(startupScan, startupNavigate, startupSandbox))
        {
            Exit();
            return;
        }

        PendingScanPath = startupScan;
        PendingSandboxPath = startupSandbox;

        // 如果上次被硬杀在门桌面上，先把桌面拉回 Default 再建窗口
        Services.Security.GateSentinel.HealOnStartup();

        // 首次启动引导（OOBE）：V1.1 统一使用 WPF 液态玻璃 OOBE；未完成或显式 --oobe 时先展示，取消则退出。
        var forceOobe = argv.Any(a => string.Equals(a, "--oobe", StringComparison.OrdinalIgnoreCase));
        if (forceOobe || !AppSettings.Current.OobeCompleted)
        {
            var completed = false;
            try
            {
                completed = await Services.Wpf.WpfBridge.ShowOobeAsync();
                if (completed)
                {
                    // WPF OOBE 与主程序共享同一份 settings.json / accounts.dat，
                    // 重新载入，避免主程序持有的旧静态缓存把刚保存的配置覆盖掉。
                    AppSettings.Load();
                    Services.Sharing.AccountStore.Reload();
                }
            }
            catch (Exception ex)
            {
                AuditLog.Write("oobe", "wpf-failed", false, ex.ToString());
                var oobe = new Views.OobeWindow();
                completed = await oobe.ShowAsync();
            }

            if (!completed)
            {
                AuditLog.Write("oobe", "cancelled", true, forceOobe ? "--oobe" : "first-run");
                Exit();
                return;
            }
        }

        LaunchMain(startupNavigate);
    }

    /// <summary>从设置页重新运行首次引导。返回 true 表示用户完成并保存了配置。</summary>
    public static async Task<bool> RunOobeAsync()
    {
        bool ok;
        try
        {
            ok = await Services.Wpf.WpfBridge.ShowOobeAsync();
        }
        catch
        {
            var oobe = new Views.OobeWindow();
            ok = await oobe.ShowAsync();
        }

        if (ok)
        {
            AppSettings.Load();
            Services.Sharing.AccountStore.Reload();
            ToastCenter.SyncFromSettings();
        }
        return ok;
    }

    /// <summary>创建主窗口、托盘并启动实时防护（首次启动会在 OOBE 完成后才走到这里）。</summary>
    private static void LaunchMain(string? startupNavigate = null)
    {
        // 开机自启自愈：如果 Run 项被清理/禁用或路径过期，每次正常启动时按设置补回。
        try
        {
            if (AppSettings.Current.StartWithWindows)
            {
                StartupRegistration.Ensure();
            }
        }
        catch
        {
            // 自启修复失败不影响主程序启动
        }

        Services.Wpf.WpfBridge.Initialize();
        Services.GlassTheme.Apply();
        MainWindow = new MainWindow();
        MainWindow.Activate();
        if (!string.IsNullOrWhiteSpace(startupNavigate))
        {
            MainWindow.NavigateTo(startupNavigate);
        }

        // 等主界面首帧就绪后，让仍未关闭的 WPF OOBE 玻璃窗淡出，完成从 OOBE 到概览页的补间交接。
        _ = Task.Run(async () =>
        {
            await Task.Delay(650);
            Services.Wpf.WpfBridge.CompleteOobeTransition();
        });

        // 任务栏托盘常驻：关窗口只是收起来，防护继续跑；真正退出必须从托盘菜单或“退出”项并过验证。
        var tray = new TrayIcon(
            "WindGird Plus · 防护运行中",
            "打开主窗口",
            "退出 WindGird…",
            () => MainWindow.RestoreFromTray(),
            () => _ = MainWindow.RequestExitAsync(),
            pauseText: () => Services.Realtime.RealtimePause.MenuText,
            onPause: () => Services.Realtime.RealtimePause.Toggle(),
            sandboxText: "用沙箱打开文件…",
            onSandbox: () => _ = MainWindow.OpenSandboxPickerAsync());

        // 启动自检：自己的签名是否有效、指纹是否还是我们钉死的那一张。
        // 这条能在"程序被人替换成同名文件"时立刻冒出来，比事后看日志强。
        SelfSignatureCheck();

        var ico = System.IO.Path.Combine(AppContext.BaseDirectory, "Assets", "WindGird.ico");
        tray.Show(ico);
        TrayLifecycle.Attach(tray);



        StartRealtimeGuard();
        StartFileTransactionGuard();
        Services.ShellIntegration.EnsureSandboxVerb();
        Services.Browser.BrowserDownloadGuard.Instance.Start();
        Services.Browser.EdgeBridgeServer.Start();
        // 27H2：MindUp 机器自主学习与强力弹窗广告拦截随主程序后台启动。
        Services.MindUp.MindUpService.Instance.Start();
        Services.Protection.PopupAdBlocker.Instance.Start();
        // V1.5.0 OneSync：按用户设置启动虚拟显存补给池与防护录像（均默认关闭/按需启用）。
        Services.OneSync.VirtualVramService.Instance.Start();
        Services.Recording.ProtectionRecorder.Start();
        // V1.4.1：升级清理旧版 ClassIsland 接管插件，保证不再修改或隐藏 ClassIsland。
        _ = Task.Run(() => { try { Services.ClassIslandOverlayDetector.CleanupLegacyPlugin(); } catch { } });
        ToastCenter.Info("WindGird Plus 已启动", "实时防护、浏览器下载预检与 WPF 液态玻璃提示已就绪。", "clean");
        StartBackgroundUpdateCheck();
    }

    /// <summary>
    /// OTA 后台更新：启动 6 秒后首次查询 Gitee / GitHub Release，之后默认每 5 分钟检查一次。
    /// 默认 auto：自动下载 + 校验发布者签名 + 自动静默安装并重启；
    /// prompt：自动下载 + 校验签名，完成后弹窗提示，用户点击才安装；
    /// off：不自动检查（设置页仍可手动检查）。
    /// </summary>
    private static void StartBackgroundUpdateCheck()
    {
        if (UpdateService.CurrentMode == UpdateService.ModeOff)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try { await Task.Delay(6000).ConfigureAwait(false); } catch { }

            while (true)
            {
                var mode = UpdateService.CurrentMode;
                if (mode == UpdateService.ModeOff)
                {
                    return; // 设置里关闭了自动更新
                }

                try
                {
                    var result = await UpdateService.CheckAsync().ConfigureAwait(false);
                    if (result.HasUpdate && result.Release is { } release)
                    {
                        Services.AuditLog.Write("update", "available", true,
                            $"current={UpdateService.CurrentVersionText} latest={release.VersionText} source={release.Source} mode={mode}");

                        if (mode == UpdateService.ModePrompt)
                        {
                            if (!UpdateService.ShouldThrottleAuto(release.VersionText, "prompt", TimeSpan.FromHours(12)))
                            {
                                Services.Wpf.WpfBridge.Toast(
                                    "发现 WindGird 新版本",
                                    $"v{release.VersionText} 正在后台下载，完成后会再次提示。",
                                    "info");

                                var promptPath = await UpdateService.DownloadAsync(release).ConfigureAwait(false);
                                UpdateService.MarkAutoAction(release.VersionText, "prompt");

                                Services.Wpf.WpfBridge.Toast(
                                    "更新已下载并通过签名校验",
                                    $"v{release.VersionText} 已准备就绪。点击“立即安装”，程序会退出并在安装完成后自动重启。",
                                    "info",
                                    "立即安装",
                                    () => InstallDownloadedUpdate(promptPath, release, fromAutoPrompt: true));
                            }
                        }
                        else if (mode == UpdateService.ModeAuto)
                        {
                            if (!UpdateService.ShouldThrottleAuto(release.VersionText, "auto", TimeSpan.FromHours(6)) &&
                                !UpdateService.ShouldThrottleAuto(release.VersionText, "auto-cancel", TimeSpan.FromHours(1)))
                            {
                                Services.Wpf.WpfBridge.Toast(
                                    "正在自动更新 WindGird",
                                    $"发现新版本 v{release.VersionText}，正在后台下载并校验签名。",
                                    "info");

                                var installerPath = await UpdateService.DownloadAsync(release).ConfigureAwait(false);
                                Services.AuditLog.Write("update", "auto-install-start", true, $"version={release.VersionText}");

                                Services.Wpf.WpfBridge.Toast(
                                    "正在安装更新",
                                    $"v{release.VersionText} 已通过签名校验。WindGird 将退出并自动完成安装；如出现 UAC 提示请选择“是”。",
                                    "info");

                                InstallDownloadedUpdate(installerPath, release, fromAutoPrompt: false);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Services.AuditLog.Write("update", "background-update-failed", false, ex.Message);
                }

                try { await Task.Delay(UpdateService.CheckInterval).ConfigureAwait(false); } catch { }
            }
        });
    }

    /// <summary>启动已校验的更新包；UAC 取消或失败时给出提示并保留当前实例继续运行。</summary>
    private static void InstallDownloadedUpdate(string installerPath, UpdateRelease release, bool fromAutoPrompt)
    {
        try
        {
            UpdateService.ApplyUpdate(installerPath);
            UpdateService.MarkAutoAction(release.VersionText, fromAutoPrompt ? "prompt-installed" : "auto");
            // 给安装引导器留出启动时间，然后正常退出当前实例，由静默安装覆盖文件并重新拉起。
            _ = Task.Run(async () =>
            {
                await Task.Delay(1200).ConfigureAwait(false);
                try
                {
                    MainWindow?.DispatcherQueue.TryEnqueue(ExitForUpdate);
                }
                catch
                {
                    ExitForUpdate();
                }
            });
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            Services.AuditLog.Write("update", "uac-cancelled", true, release.VersionText);
            UpdateService.MarkAutoAction(release.VersionText, "auto-cancel");
            Services.Wpf.WpfBridge.Toast(
                "更新已取消",
                $"未获得管理员授权，v{release.VersionText} 未安装。1 小时内不再自动提示，也可到“设置 → 关于”中手动更新。",
                "warning");
        }
        catch (Exception ex)
        {
            Services.AuditLog.Write("update", "auto-install-failed", false, ex.Message);
            UpdateService.MarkAutoAction(release.VersionText, "auto-cancel");
            Services.Wpf.WpfBridge.Toast(
                "自动更新失败",
                ex.Message + "\n可在“设置 → 关于”中手动检查并安装。",
                "danger");
        }
    }

    /// <summary>OTA 更新启动后正常退出当前实例：停掉实时防护与托盘，交给静默安装覆盖并重启。</summary>
    public static void ExitForUpdate()
    {
        Services.AuditLog.Write("app", "exit-for-update", true, string.Empty);
        try { RealtimeGuard.Instance.Stop(); } catch { }
        try { Services.Protection.PopupAdBlocker.Instance.Stop(); } catch { }
        try { StopFileTransactionGuard(); } catch { }
        try { TrayLifecycle.Dispose(); } catch { }
        Application.Current.Exit();
    }

    /// <summary>
    /// 起实时防护。放在托盘之后，命中时才能直接弹气泡。
    /// 引擎是惰性加载的，第一次真正判定文件时才载入模型（约 300ms），不拖慢启动。
    /// </summary>
    private static void StartRealtimeGuard()
    {
        var guard = RealtimeGuard.Instance;
        guard.MaliciousDetected += entry =>
        {
            Services.Wpf.WpfBridge.Toast(
                "已拦截可疑程序",
                $"{entry.FileName} 得分 {entry.Score:0.0000}，已加密移入隔离区。",
                "danger",
                "打开隔离区",
                () => MainWindow?.NavigateTo("quarantine"));

            TrayLifecycle.SetTooltip($"WindGird Plus · 已隔离 {guard.QuarantinedCount} 个");
        };

        guard.KernelDeleteRequested += req =>
        {
            var win32 = Services.Driver.NtPathMapper.ToWin32Path(req.NtPath);
            if (string.IsNullOrWhiteSpace(win32)) win32 = req.NtPath;
            var procName = "未知程序";
            try
            {
                using var proc = System.Diagnostics.Process.GetProcessById((int)req.ProcessId);
                procName = proc.ProcessName + ".exe";
            }
            catch
            {
                // 进程可能已经退出，保留通用描述
            }
            var fileName = Path.GetFileName(win32);
            if (string.IsNullOrWhiteSpace(fileName)) fileName = win32;

            var resolved = 0;
            void Resolve(bool allow)
            {
                if (Interlocked.Exchange(ref resolved, 1) != 0) return;
                var ok = guard.ResolveKernelDelete(req.RequestId, allow);
                Services.AuditLog.Write("kernel-guard", allow ? "delete-allowed" : "delete-blocked", ok,
                    $"pid={req.ProcessId} recent={req.RecentCount} target={win32}");
            }

            var body = $"{procName}（PID {req.ProcessId}）试图删除：{fileName}\n" +
                       $"最近 1 秒内该程序已尝试删除 {req.RecentCount} 个受保护目录中的文件。\n" +
                       "允许后将放行该程序 4 秒内的删除；超时自动阻止。";
            Services.Wpf.WpfBridge.Toast(
                "WindGird 实时文件防护",
                body,
                "warning",
                "允许继续",
                () => Resolve(true),
                "阻止删除",
                () => Resolve(false),
                15,
                () => Resolve(false));

            // 兜底：即使界面未能弹出或用户未操作，也在内核 18 秒超时前明确拒绝。
            _ = Task.Run(async () =>
            {
                await Task.Delay(17000).ConfigureAwait(false);
                Resolve(false);
            });
        };

        if (AppSettings.Current.RealtimeProtection)
        {
            guard.Start();
        }
    }

    private static Services.Security.FileTransactionGuard? _fileTxGuard;

    /// <summary>
    /// 文件事务看门狗：启动时镜像受保护目录（文档/桌面/图片）到回滚保险库，
    /// 监测 1 秒内超过 100 个文件被集中改写且带高熵加密特征时，冻结原文件备份并询问是否回滚。
    /// 用户取消时备份保留在该开机会话目录，下次重启后自动清除。
    /// </summary>
    private static void StartFileTransactionGuard()
    {
        try
        {
            var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            var pictures = Environment.GetFolderPath(Environment.SpecialFolder.MyPictures);
            var roots = new[] { docs, desktop, pictures }
                .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
                .ToArray();
            if (roots.Length == 0) return;

            var vault = Path.Combine(AppSettings.DataDirectory, "RollbackVault");
            var maxVaultBytes = (long)AppSettings.Current.RollbackVaultMaxMb * 1024 * 1024;
            var guard = new Services.Security.FileTransactionGuard(vault, roots, maxVaultBytes);
            guard.Log = msg =>
            {
                var ransomware = msg.Contains("RANSOMWARE", StringComparison.OrdinalIgnoreCase);
                var declined = msg.Contains("declined", StringComparison.OrdinalIgnoreCase);
                var deletionBlocked = msg.Contains("deletion-burst", StringComparison.OrdinalIgnoreCase);
                Services.AuditLog.Write("txguard",
                    deletionBlocked ? "deletion-burst-blocked" : ransomware ? "ransomware-suspected" : declined ? "rollback-declined" : "event",
                    true, msg);
            };
            guard.DeletionBlocked = summary =>
            {
                // 标准版没有内核 Minifilter，用户态守护也无法事前阻止删除；
                // 没有可用备份可恢复时只写审计日志，不再反复弹“已阻止但没有备份”的误导提示。
                if (summary.RestoredFiles <= 0)
                {
                    return;
                }
                var body = $"检测到 1 秒内删除 {summary.DeletedFiles} 个文件，已自动从备份恢复 {summary.RestoredFiles} 个。";
                Services.Wpf.WpfBridge.Toast("已恢复被批量删除的文件", body, "clean",
                    category: Services.Wpf.NotificationCategory.Block);
                TrayLifecycle.SetTooltip($"WindGird Plus · 已恢复 {summary.RestoredFiles} 个被删除文件");
            };
            guard.ConfirmRollbackAsync = async summary =>
            {
                var msg = $"检测到疑似勒索加密行为：{summary.Reason}\n\n" +
                          $"示例文件：\n{summary.SamplePaths}\n\n" +
                          "按「确认」立即用备份恢复原文件；按 Esc 或取消则暂不回滚，备份保留到下次重启前。";
                var result = await Services.Security.SecureDesktopGate.ConfirmAsync(
                    "WindGird 文件回滚确认", msg).ConfigureAwait(false);
                var rollback = result == Services.Security.SecureDesktopGate.Result.Confirmed;
                Services.AuditLog.Write("txguard", "rollback-choice", true,
                    $"result={result} changed={summary.ChangedFiles} encrypted={summary.EncryptedLike} rollback={rollback}");
                if (rollback)
                {
                    Services.Wpf.WpfBridge.Toast("已回滚被加密文件",
                        $"已从备份恢复 {summary.EncryptedLike} 个疑似被加密的文件。", "clean");
                }
                else
                {
                    Services.Wpf.WpfBridge.Toast("已保留原文件备份",
                        "本次不回滚；备份将在下次重启后自动清除。", "warn");
                }
                return rollback;
            };
            guard.Start();
            _fileTxGuard = guard;
        }
        catch (Exception ex)
        {
            Services.AuditLog.Write("txguard", "start-failed", false, ex.Message);
        }
    }

    private static void StopFileTransactionGuard()
    {
        _fileTxGuard?.Stop();
        _fileTxGuard = null;
    }
}
