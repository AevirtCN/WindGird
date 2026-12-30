using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;

namespace WindGird.Setup.Services;

internal sealed class InstallOptions
{
    public string TargetDir { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindGird");

    public bool InstallCertificate { get; set; } = true;
    public bool DesktopShortcut { get; set; } = true;
    public bool StartMenuShortcut { get; set; } = true;
    public bool RegisterShellMenu { get; set; } = true;
    public bool LaunchAfter { get; set; }

    /// <summary>开发版：用户已勾选风险确认复选框（或命令行显式传入 --accept-dev-risk）。</summary>
    public bool DevRiskAccepted { get; set; }

    /// <summary>开发版：BitLocker 开启时用户已确认已备份恢复密钥（或命令行传入 --accept-bitlocker-risk）。</summary>
    public bool BitLockerRiskAccepted { get; set; }

    /// <summary>
    /// 安装方式：update（默认，仅替换有变化的文件，保留配置）/ fresh（全新安装，彻底删除旧程序与用户配置）。
    /// </summary>
    public string InstallMode { get; set; } = "update";

    /// <summary>全新安装时可选：先把旧用户配置备份为 .bin 存到这个目录，再删除。</summary>
    public string? BackupDir { get; set; }

    public bool IsFreshInstall => string.Equals(InstallMode, "fresh", StringComparison.OrdinalIgnoreCase);
}

internal sealed record ProgressReport(string Message, double? Fraction = null, bool IsError = false, bool Log = true);

internal sealed record InstallResult(
    bool Success,
    string Message,
    string ExecutablePath,
    bool CertificateInstalled,
    bool IsDevelopment = false,
    bool RebootRequired = false,
    string? Notice = null);

/// <summary>
/// 安装流程本体：切载荷 → 解压 → 装根证书 → 结束旧进程 → 铺文件 → 快捷方式 → 右键菜单。
/// 界面和 --silent 命令行都调这一个入口，避免两条路径行为不一致。
/// </summary>
internal static class SetupEngine
{
    public static bool IsElevated
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public static async Task<InstallResult> RunAsync(
        InstallOptions options,
        IProgress<ProgressReport> progress,
        CancellationToken cancellationToken)
    {
        string? tempRoot = null;
        var certInstalled = false;

        void Report(string message, double? fraction = null, bool log = true) =>
            progress.Report(new ProgressReport(message, fraction, false, log));

        try
        {
            string stage;

            if (Payload.HasExternalStage)
            {
                // 单文件安装包已经在引导阶段把 app/ cert/ 解到本地了，这里不再重复解压 220MB
                Report("解压阶段已在引导程序中完成，继续安装。", 0.48);
                stage = Payload.ExternalStage!;
            }
            else
            {
                Report("读取安装包内的压缩载荷…", 0.02);
                var info = Payload.Locate();
                Report($"载荷 {info.SizeMb:0.0} MB（7z / LZMA2 极限压缩），开始解包。", 0.05);

                tempRoot = Path.Combine(Path.GetTempPath(), "WindGirdSetup", Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(tempRoot);

                var archive = Payload.SpillArchive(info, tempRoot, new Progress<double>(p =>
                    Report($"释放压缩载荷 {p * 100:0}%", 0.05 + (p * 0.05), log: false)));
                Report("压缩载荷已就位。", 0.10);

                cancellationToken.ThrowIfCancellationRequested();

                var sevenZip = Payload.ExtractSevenZip(tempRoot);
                stage = Path.Combine(tempRoot, "stage");
                Report("正在解压安装文件（极限压缩包，这一步最慢）…", 0.11);
                await Task.Run(() => Payload.Decompress(sevenZip, archive, stage, (p, done, total) =>
                {
                    var mb = total > 0 ? $"{done / 1024d / 1024d:0.0} / {total / 1024d / 1024d:0.0} MB" : $"{p * 100:0}%";
                    Report($"正在解压安装文件 {mb}", 0.11 + p * 0.35, log: false);
                }, m => Report(m, 0.46)), cancellationToken);
            }

            if (!Directory.Exists(Path.Combine(stage, "app")))
            {
                throw new InvalidOperationException("压缩包里找不到 app 目录，安装包内容损坏。");
            }

            var payloadExe = Path.Combine(stage, "app", "WindGird.exe");
            if (!File.Exists(payloadExe))
            {
                throw new InvalidOperationException("压缩包里找不到 WindGird.exe，安装包内容损坏。");
            }

            if (!Payload.HasExternalStage)
            {
                Report("文件解压完成。", 0.48);
            }

            cancellationToken.ThrowIfCancellationRequested();

            // ---- 是否开发版（内核驱动 + 测试签名）----
            var isDev = DevEdition.IsDevStage(stage);
            if (isDev && !options.DevRiskAccepted)
            {
                return new InstallResult(false,
                    "未确认开发版风险提示，安装已终止。请重新运行安装程序并勾选风险确认复选框后再安装。",
                    string.Empty, false, true);
            }

            if (isDev && options.InstallCertificate == false)
            {
                return new InstallResult(false,
                    "开发版必须安装测试签名证书链，不能取消“安装根证书”。", string.Empty, false, true);
            }

            // ---- 全新安装：先备份（可选）再彻底删除旧程序与用户配置 ----
            // 这些步骤会扫描/压缩/删除旧用户数据（回滚金库 RollbackVault 可能有上万个文件、数 GB），
            // 必须放到后台线程执行，否则会卡死界面线程，窗口直接白屏“未响应”。
            if (options.IsFreshInstall)
            {
                await Task.Run(() =>
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    StopRunningInstances();

                    if (!string.IsNullOrWhiteSpace(options.BackupDir))
                    {
                        Report("全新安装：先把原用户配置压缩备份为 .bin …", 0.49);
                        try
                        {
                            var backup = UserDataBackup.Backup(options.BackupDir!, m => Report(m, 0.49, log: false));
                            Report($"原配置已备份：{backup.FilePath}（{backup.FileCount} 个文件，{backup.Bytes / 1024.0 / 1024.0:0.0} MB）", 0.50);
                        }
                        catch (InvalidOperationException ex) when (ex.Message.Contains("没有找到可备份", StringComparison.Ordinal))
                        {
                            Report("没有找到可备份的配置（只剩回滚金库等临时数据），跳过配置备份。", 0.50);
                        }
                    }

                    Report("正在全新安装：彻底清理旧程序与用户数据（含回滚金库，文件较多请稍候）…", 0.505);
                    var existing = UserDataBackup.Detect(options.TargetDir);
                    var cleanDir = existing.Installed && !string.IsNullOrWhiteSpace(existing.TargetDir)
                        ? existing.TargetDir
                        : options.TargetDir;

                    var uninstallProgress = new DelegateProgress<ProgressReport>(r =>
                    {
                        if (!string.IsNullOrEmpty(r.Message))
                        {
                            Report(r.Message, r.Fraction is { } f ? 0.505 + f * 0.035 : null, log: false);
                        }
                    });
                    Uninstall(cleanDir, uninstallProgress);
                    if (!string.Equals(cleanDir, options.TargetDir, StringComparison.OrdinalIgnoreCase))
                    {
                        try { if (Directory.Exists(options.TargetDir)) Directory.Delete(options.TargetDir, true); } catch { }
                    }

                    try
                    {
                        UserDataBackup.DeleteAllUserData(m => Report(m, 0.54, log: false));
                    }
                    catch (Exception ex)
                    {
                        throw new IOException("无法彻底清理旧用户配置：" + ex.Message + "。请关闭占用文件的程序后重试。", ex);
                    }

                    Report("旧程序与原用户配置已彻底删除。", 0.54);
                    cancellationToken.ThrowIfCancellationRequested();
                }, cancellationToken);
            }

            // ---- 根证书 ----
            if (options.InstallCertificate)
            {
                var cerPath = Path.Combine(stage, "cert", "WindGird.cer");
                Report("正在把根证书装进“受信任的根证书颁发机构”…", 0.52);

                if (!IsElevated)
                {
                    throw new UnauthorizedAccessException("安装根证书需要管理员权限。");
                }

                using var cert = CertTools.Load(cerPath);
                Report("证书：" + CertTools.Describe(cert), 0.54);
                certInstalled = CertTools.InstallMachineRoot(cert);
                Report(certInstalled ? "根证书已安装到本地计算机。" : "根证书已存在，跳过。", 0.58);
            }
            else
            {
                Report("已跳过根证书安装（会影响签名信任与“未知发布者”提示）。", 0.58);
            }

            cancellationToken.ThrowIfCancellationRequested();

            // ---- 结束正在运行的旧实例 ----
            var killed = StopRunningInstances();
            if (killed > 0)
            {
                Report($"已结束 {killed} 个正在运行的 WindGird 进程（否则文件被占用）。", 0.59);
            }

            // ---- 铺文件 ----
            var incremental = !options.IsFreshInstall;
            Report(incremental
                ? $"更新安装到 {options.TargetDir}（仅替换有变化的文件，保留配置）…"
                : $"安装到 {options.TargetDir} …", 0.60);
            var copyClock = Stopwatch.StartNew();
            long lastCopyReport = -1000;
            var copy = await Task.Run(
                () => CopyTree(Path.Combine(stage, "app"), options.TargetDir, incremental, (done, total, filesDone, filesTotal) =>
                {
                    var tick = copyClock.ElapsedMilliseconds;
                    var frac = total > 0 ? done / (double)total : 0;
                    if (tick - lastCopyReport < 90 && frac < 1)
                    {
                        return;
                    }

                    lastCopyReport = tick;
                    var mb = total > 0 ? $"{done / 1024d / 1024d:0.0} / {total / 1024d / 1024d:0.0} MB" : "";
                    Report(incremental
                        ? $"检查并写入文件 {filesDone}/{filesTotal} · {mb}"
                        : $"写入程序文件 {filesDone}/{filesTotal} · {mb}",
                        0.60 + frac * 0.25, log: false);
                }, cancellationToken),
                cancellationToken);
            Report(incremental
                ? $"文件检查完成：更新 {copy.Copied} 个，跳过未变化的 {copy.Skipped} 个。"
                : $"已写入 {copy.Copied} 个文件。", 0.86);

            // ---- 快捷方式 ----
            var installedExe = Path.Combine(options.TargetDir, "WindGird.exe");
            var icon = Path.Combine(options.TargetDir, "Assets", "WindGird.ico");
            var uninstallScript = Path.Combine(options.TargetDir, "Assets", "uninstall.ps1");
            if (!File.Exists(uninstallScript))
            {
                var stagedScript = Path.Combine(stage, "app", "Assets", "uninstall.ps1");
                if (File.Exists(stagedScript))
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(uninstallScript)!);
                    File.Copy(stagedScript, uninstallScript, true);
                }
            }

            if (!File.Exists(uninstallScript))
            {
                throw new InvalidOperationException("安装包缺少卸载脚本 Assets\\uninstall.ps1，安装包内容不完整。");
            }

            // ---- 开发版：测试签名证书、内核驱动、bcdedit testsigning on ----
            DevSetupResult? devResult = null;
            if (isDev)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var preProbe = DevEnvironmentProbe.Probe();
                if (preProbe.BlockingReason is { } blockReason)
                {
                    throw new InvalidOperationException(blockReason);
                }

                if (preProbe.BitLocker == true && !options.BitLockerRiskAccepted)
                {
                    throw new InvalidOperationException(
                        "检测到 BitLocker 已开启。修改启动配置后重启时可能需要输入 BitLocker 恢复密钥；" +
                        "请确认你已备份恢复密钥后再继续安装（界面中会弹出二次确认，命令行请加 --accept-bitlocker-risk）。");
                }

                devResult = DevSetup.Install(
                    stage,
                    options.TargetDir,
                    (message, fraction) => Report(message, fraction),
                    cancellationToken);
                Report("内核驱动已注册，测试签名配置完成。", 0.915);
            }

            if (isDev)
            {
                try
                {
                    File.WriteAllText(Path.Combine(options.TargetDir, "dev-edition.flag"),
                        "WindGird For Development\r\n内核驱动 + 测试签名版\r\n");
                }
                catch
                {
                    // 标记文件写失败不影响安装；卸载脚本还能靠 ProgramData 状态文件识别
                }
            }

            if (options.DesktopShortcut)
            {
                var lnk = Path.Combine(Shortcuts.DesktopPath, isDev ? "WindGird For Development.lnk" : "WindGird Plus.lnk");
                if (Shortcuts.TryCreate(lnk, installedExe, null, options.TargetDir, File.Exists(icon) ? icon : null, out var err))
                {
                    Report("已创建桌面快捷方式。", 0.94);
                }
                else
                {
                    Report("桌面快捷方式创建失败：" + err, 0.94);
                }
            }

            if (options.StartMenuShortcut)
            {
                var dir = Path.Combine(Shortcuts.StartMenuProgramsPath, isDev ? "WindGird For Development" : "WindGird");
                Directory.CreateDirectory(dir);
                var lnk = Path.Combine(dir, isDev ? "WindGird For Development.lnk" : "WindGird Plus.lnk");
                if (Shortcuts.TryCreate(lnk, installedExe, null, options.TargetDir, File.Exists(icon) ? icon : null, out var err))
                {
                    Report("已创建开始菜单项。", 0.95);
                }
                else
                {
                    Report("开始菜单项创建失败：" + err, 0.95);
                }

                var uninstallLnk = Path.Combine(dir, isDev ? "卸载 WindGird For Development.lnk" : "卸载 WindGird Plus.lnk");
                var psExe = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    "WindowsPowerShell", "v1.0", "powershell.exe");
                if (Shortcuts.TryCreate(
                        uninstallLnk,
                        psExe,
                        BuildUninstallArguments(uninstallScript, options.TargetDir),
                        options.TargetDir,
                        File.Exists(icon) ? icon : null,
                        out var uninstallErr))
                {
                    Report("已创建开始菜单卸载项。", 0.955);
                }
                else
                {
                    Report("开始菜单卸载项创建失败：" + uninstallErr, 0.955);
                }
            }

            // ---- 系统“应用和功能”卸载项 ----
            if (File.Exists(installedExe))
            {
                try
                {
                    if (RegisterUninstallEntry(options.TargetDir, uninstallScript, installedExe, icon, isDev))
                    {
                        Report("已注册系统卸载项（设置 → 应用 → 已安装的应用）。", 0.965);
                    }
                    else
                    {
                        Report("系统卸载项注册失败（仍可通过开始菜单卸载）。", 0.965);
                    }
                }
                catch (Exception ex)
                {
                    Report("系统卸载项注册失败：" + ex.Message, 0.965);
                }
            }

            // ---- 右键菜单 ----
            if (options.RegisterShellMenu && File.Exists(installedExe))
            {
                Report("注册“用 WindGird 扫描”右键菜单…", 0.97);
                try
                {
                    using var process = Process.Start(new ProcessStartInfo(installedExe, "--shell-register")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true
                    });
                    process?.WaitForExit(15_000);
                    Report("右键菜单已注册（当前用户）。", 0.99);
                }
                catch (Exception ex)
                {
                    Report("右键菜单注册失败：" + ex.Message, 0.99);
                }
            }

            // ---- 清理 ----
            try
            {
                if (tempRoot is not null && Directory.Exists(tempRoot))
                {
                    Directory.Delete(tempRoot, true);
                }
            }
            catch
            {
                // 临时目录删不掉不影响安装结果
            }

            var devNotice = devResult is null ? null :
                devResult.RebootRequired
                    ? "需要重启电脑：重启后“测试模式”才会生效并加载 WindGirdKernel 内核驱动（桌面右下角会出现“测试模式”水印）。"
                    : "内核驱动已加载。";
            Report("安装完成。", 1.0);
            return new InstallResult(true, "安装完成", installedExe, certInstalled,
                isDev, devResult?.RebootRequired ?? false, devNotice ?? devResult?.Warning);
        }
        catch (OperationCanceledException)
        {
            return new InstallResult(false, "安装已取消。", string.Empty, certInstalled);
        }
        catch (Exception ex)
        {
            return new InstallResult(false, ex.Message, string.Empty, certInstalled);
        }
    }

    private static int StopRunningInstances()
    {
        var killed = 0;
        foreach (var process in Process.GetProcessesByName("WindGird"))
        {
            try
            {
                process.Kill(true);
                process.WaitForExit(5000);
                killed++;
            }
            catch
            {
                // 权限不够或进程已退出：继续，后面复制文件时再报错
            }
            finally
            {
                process.Dispose();
            }
        }

        return killed;
    }

    private sealed record CopyStats(int Copied, int Skipped);

    private sealed class DelegateProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    /// <summary>
    /// 更新安装（incremental=true）：先比文件长度，长度相同再比 SHA256，只覆盖真正有变化的文件；
    /// 全新安装（incremental=false）：目标目录已清空，直接写入全部文件。
    /// </summary>
    private static CopyStats CopyTree(
        string source,
        string target,
        bool incremental,
        Action<long, long, int, int>? onProgress,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(target);

        foreach (var dir in Directory.GetDirectories(source, "*", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var rel = Path.GetRelativePath(source, dir);
            Directory.CreateDirectory(Path.Combine(target, rel));
        }

        var files = Directory.GetFiles(source, "*", SearchOption.AllDirectories);
        long totalBytes = 0;
        foreach (var file in files)
        {
            try
            {
                totalBytes += new FileInfo(file).Length;
            }
            catch
            {
                // 忽略无法读取长度的文件，进度最多略少算
            }
        }

        long doneBytes = 0;
        var filesDone = 0;
        var copied = 0;
        var skipped = 0;
        var totalFiles = files.Length;

        void Report() =>
            onProgress?.Invoke(Interlocked.Read(ref doneBytes), totalBytes, Volatile.Read(ref filesDone), totalFiles);

        onProgress?.Invoke(0, totalBytes, 0, totalFiles);

        // 并行写文件（最多 4 路），既能让大量小文件在 SSD 上明显提速，又不会把机械硬盘搞成随机写。
        var options = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 4),
            CancellationToken = cancellationToken
        };

        Parallel.ForEach(files, options, file =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var rel = Path.GetRelativePath(source, file);
            var destination = Path.Combine(target, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);

            var length = 0L;
            try
            {
                length = new FileInfo(file).Length;
            }
            catch
            {
                // 忽略
            }

            if (incremental && File.Exists(destination) && SameFileContent(file, destination))
            {
                Interlocked.Increment(ref skipped);
                Interlocked.Add(ref doneBytes, length);
                Interlocked.Increment(ref filesDone);
                Report();
                return;
            }

            long lastWritten = 0;
            CopyFileStreaming(file, destination, length, written =>
            {
                var delta = written - Volatile.Read(ref lastWritten);
                if (delta > 0)
                {
                    Volatile.Write(ref lastWritten, written);
                    Interlocked.Add(ref doneBytes, delta);
                    Report();
                }
            }, cancellationToken);

            Interlocked.Increment(ref copied);
            Interlocked.Increment(ref filesDone);
            Report();
        });

        return new CopyStats(copied, skipped);
    }

    /// <summary>按 1MB 块复制，既能在大文件中途取消，也能把写入字节实时回报给进度条。</summary>
    private static void CopyFileStreaming(
        string source,
        string destination,
        long knownLength,
        Action<long> onBytes,
        CancellationToken cancellationToken)
    {
        try
        {
            var attrs = File.GetAttributes(destination);
            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(destination, attrs & ~FileAttributes.ReadOnly);
            }
        }
        catch
        {
            // 目标不存在或无法改属性时直接覆盖
        }

        long written = 0;
        using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, FileOptions.SequentialScan))
        using (var output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
        {
            var buffer = new byte[1 << 20];
            int read;
            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                output.Write(buffer, 0, read);
                written += read;
                onBytes(written);
            }
        }

        try
        {
            File.SetLastWriteTimeUtc(destination, File.GetLastWriteTimeUtc(source));
        }
        catch
        {
            // 时间戳失败不影响安装
        }

        if (knownLength != written)
        {
            onBytes(written);
        }
    }

    private static bool SameFileContent(string a, string b)
    {
        try
        {
            var fa = new FileInfo(a);
            var fb = new FileInfo(b);
            if (!fa.Exists || !fb.Exists || fa.Length != fb.Length)
            {
                return false;
            }

            if (fa.Length == 0)
            {
                return true;
            }

            // 上次安装时 CopyFileStreaming 会把目标文件时间写回为源文件时间。
            // 长度相同且修改时间一致时直接判定内容未变，避免更新安装时把几百 MB 程序文件全部重新 SHA256。
            if (fa.LastWriteTimeUtc == fb.LastWriteTimeUtc)
            {
                return true;
            }

            using var sa = File.Open(a, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sb = File.Open(b, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var ha = SHA256.HashData(sa);
            var hb = SHA256.HashData(sb);
            return ha.AsSpan().SequenceEqual(hb);
        }
        catch
        {
            return false;
        }
    }

    private const string PinnedThumbprint = "61BFEB13461B071E12096B904DD917B050747945";
    private const string LegacyPinnedThumbprint = "CBEA3F2C824671AB848A02ABDDF04EB26DE7BA29";
    private const string UninstallKeyName = "WindGirdPlus";

    private static string PowerShellPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System),
        "WindowsPowerShell", "v1.0", "powershell.exe");

    /// <summary>开始菜单卸载快捷方式 / 系统卸载项的 PowerShell 参数。</summary>
    private static string BuildUninstallArguments(string scriptPath, string targetDir, string extra = "")
    {
        var args = $"-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{scriptPath}\" -TargetDir \"{targetDir}\"";
        return string.IsNullOrWhiteSpace(extra) ? args : args + " " + extra;
    }

    private static bool RegisterUninstallEntry(string targetDir, string uninstallScript, string installedExe, string icon, bool isDev)
    {
        var uninstallKeyName = isDev ? "WindGirdForDevelopment" : UninstallKeyName;
        var displayName = isDev ? "WindGird For Development" : "WindGird Plus";
        var psExe = PowerShellPath;
        if (!File.Exists(psExe))
        {
            psExe = "powershell.exe";
        }

        var version = typeof(SetupEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
        long bytes = 0;
        try
        {
            foreach (var file in Directory.GetFiles(targetDir, "*", SearchOption.AllDirectories))
            {
                bytes += new FileInfo(file).Length;
            }
        }
        catch
        {
            // 大小统计失败不影响卸载项
        }

        var estimatedKb = (int)Math.Min(int.MaxValue, Math.Max(1, bytes / 1024));
        var iconValue = File.Exists(icon) ? icon + ",0" : installedExe + ",0";
        var hives = IsElevated
            ? new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser }
            : new[] { RegistryHive.CurrentUser };

        foreach (var hive in hives)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                using var key = baseKey.CreateSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + uninstallKeyName,
                    writable: true);
                if (key is null)
                {
                    continue;
                }

                key.SetValue("DisplayName", displayName, RegistryValueKind.String);
                key.SetValue("DisplayVersion", version, RegistryValueKind.String);
                key.SetValue("Publisher", "AevirtCN", RegistryValueKind.String);
                key.SetValue("InstallLocation", targetDir, RegistryValueKind.String);
                key.SetValue("DisplayIcon", iconValue, RegistryValueKind.String);
                key.SetValue("UninstallString",
                    $"\"{psExe}\" " + BuildUninstallArguments(uninstallScript, targetDir),
                    RegistryValueKind.String);
                key.SetValue("QuietUninstallString",
                    $"\"{psExe}\" " + BuildUninstallArguments(uninstallScript, targetDir, "-Confirmed -Silent"),
                    RegistryValueKind.String);
                key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"), RegistryValueKind.String);
                key.SetValue("URLInfoAbout", "https://github.com/AevirtCN/WindGird-Features", RegistryValueKind.String);
                key.SetValue("EstimatedSize", estimatedKb, RegistryValueKind.DWord);
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                return true;
            }
            catch
            {
                // 当前 hive 没权限就试下一个
            }
        }

        return false;
    }

    /// <summary>
    /// 卸载：结束进程、移除右键菜单、系统卸载项、快捷方式、根证书，再删安装目录。
    /// 用户数据（%LOCALAPPDATA%\WindGird）保留；独立卸载脚本负责开始菜单 / 设置里的交互卸载。
    /// </summary>
    public static bool Uninstall(string targetDir, IProgress<ProgressReport> progress)
    {
        var warnings = new List<string>();

        void Warn(string step, Exception ex) => warnings.Add(step + "：" + ex.Message);

        try
        {
            progress.Report(new ProgressReport("结束正在运行的 WindGird 进程…", 0.1));
            StopRunningInstances();

            progress.Report(new ProgressReport("移除右键菜单…", 0.2));
            var exe = Path.Combine(targetDir, "WindGird.exe");
            if (File.Exists(exe))
            {
                try
                {
                    using var process = Process.Start(new ProcessStartInfo(exe, "--shell-unregister")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true
                    });
                    process?.WaitForExit(10_000);
                }
                catch (Exception ex)
                {
                    Warn("执行右键菜单注销失败", ex);
                }
            }

            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(@"Software\Classes\*\shell\WindGird.Scan", false);
                Registry.CurrentUser.DeleteSubKeyTree(@"Software\Classes\Directory\shell\WindGird.Scan", false);
            }
            catch (Exception ex)
            {
                Warn("清理右键菜单注册表失败", ex);
            }

            progress.Report(new ProgressReport("移除系统卸载项…", 0.3));
            foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
            {
                foreach (var keyName in new[] { UninstallKeyName, "WindGirdForDevelopment" })
                {
                    try
                    {
                        using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                        baseKey.DeleteSubKeyTree(
                            @"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + keyName,
                            throwOnMissingSubKey: false);
                    }
                    catch (Exception ex)
                    {
                        Warn("清理系统卸载项失败", ex);
                    }
                }
            }

            // ---- 开发版：内核驱动服务、驱动文件、测试签名证书、恢复 testsigning ----
            DevCleanupResult devCleanup;
            try
            {
                devCleanup = DevSetup.Cleanup(
                    targetDir,
                    (message, fraction) => progress.Report(new ProgressReport(message, fraction)),
                    warnings);
            }
            catch (Exception ex)
            {
                devCleanup = new DevCleanupResult(false, false, false, null);
                Warn("清理开发版内核驱动/测试签名失败", ex);
            }

            progress.Report(new ProgressReport("移除本程序安装的根证书…", 0.4));
            try
            {
                CertTools.RemoveMachineRoot(PinnedThumbprint);
                CertTools.RemoveMachineRoot(LegacyPinnedThumbprint);
            }
            catch (Exception ex)
            {
                Warn("移除根证书失败", ex);
            }

            progress.Report(new ProgressReport("删除快捷方式…", 0.55));
            foreach (var lnk in new[]
                     {
                         Path.Combine(Shortcuts.DesktopPath, "WindGird Plus.lnk"),
                         Path.Combine(Shortcuts.CommonDesktopPath, "WindGird Plus.lnk"),
                         Path.Combine(Shortcuts.DesktopPath, "WindGird For Development.lnk"),
                         Path.Combine(Shortcuts.CommonDesktopPath, "WindGird For Development.lnk")
                     })
            {
                try
                {
                    if (File.Exists(lnk))
                    {
                        File.Delete(lnk);
                    }
                }
                catch (Exception ex)
                {
                    Warn("删除桌面快捷方式失败", ex);
                }
            }

            foreach (var dir in new[]
                     {
                         Path.Combine(Shortcuts.StartMenuProgramsPath, "WindGird"),
                         Path.Combine(Shortcuts.CommonProgramsPath, "WindGird"),
                         Path.Combine(Shortcuts.StartMenuProgramsPath, "WindGird For Development"),
                         Path.Combine(Shortcuts.CommonProgramsPath, "WindGird For Development")
                     })
            {
                try
                {
                    if (Directory.Exists(dir))
                    {
                        Directory.Delete(dir, true);
                    }
                }
                catch (Exception ex)
                {
                    Warn("删除开始菜单项失败", ex);
                }
            }

            progress.Report(new ProgressReport("删除安装目录…", 0.75));
            if (Directory.Exists(targetDir))
            {
                Exception? lastError = null;
                for (var attempt = 0; attempt < 4; attempt++)
                {
                    try
                    {
                        Directory.Delete(targetDir, true);
                        lastError = null;
                        break;
                    }
                    catch (Exception ex)
                    {
                        lastError = ex;
                        Thread.Sleep(400);
                    }
                }

                if (lastError is not null)
                {
                    throw new IOException("安装目录仍有文件被占用，无法删除。", lastError);
                }
            }

            var devNote = devCleanup.RestoredTestSigning
                ? " 已恢复 testsigning off，请重启电脑以退出“测试模式”（游戏/反作弊重启后恢复）。"
                : devCleanup.RebootRequired ? " 需要重启电脑完成清理。" : string.Empty;

            if (warnings.Count == 0)
            {
                progress.Report(new ProgressReport("卸载完成。用户数据已保留（%LOCALAPPDATA%\\WindGird）。" + devNote, 1.0));
                return true;
            }

            progress.Report(new ProgressReport(
                "卸载完成，但以下步骤未完全成功：" + string.Join("；", warnings),
                1.0,
                true));
            return false;
        }
        catch (Exception ex)
        {
            progress.Report(new ProgressReport("卸载失败：" + ex.Message, 1.0, true));
            return false;
        }
    }
}
