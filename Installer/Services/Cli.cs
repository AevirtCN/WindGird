using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace WindGird.Setup.Services;

/// <summary>
/// 命令行模式：给脚本化部署和无人值守验证用。
///   WindGirdSetup.exe --verify                 检查载荷能否解开（不写系统、不需要管理员）
///   WindGirdSetup.exe --silent [--dir 路径] [--install-mode update|fresh] [--backup-dir 目录] ...
///   WindGirdSetup.exe --uninstall [--dir 路径]
///   WindGirdSetup.exe --restore-config 备份.bin
///   WindGirdSetup.exe --backup-config 存储目录
///   For Development 版静默安装必须额外加 --accept-dev-risk（BitLocker 开启时还要加 --accept-bitlocker-risk），
///   否则直接拒绝安装 —— 无人值守场景也不能在没有明示确认的情况下打开 testsigning。
/// 所有输出同时写到 %TEMP%\WindGirdSetup-cli.log，方便拿日志排查。
/// </summary>
internal static class Cli
{
    public static int Run(string[] args)
    {
        var log = new StringBuilder();
        var logPath = Path.Combine(Path.GetTempPath(), "WindGirdSetup-cli.log");
        var gate = new object();
        var progressFile = (string?)null;
        long lastProgressFileWrite = -1000;

        void Say(string message)
        {
            lock (gate)
            {
                Console.WriteLine(message);
                log.AppendLine(message);
            }
        }

        void WriteProgressFile(ProgressReport report)
        {
            var path = progressFile;
            if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(report.Message))
            {
                return;
            }

            var now = Environment.TickCount64;
            lock (gate)
            {
                var force = report.IsError || report.Fraction is >= 1.0 || report.Fraction is <= 0.0;
                if (!force && now - lastProgressFileWrite < 100)
                {
                    return;
                }

                lastProgressFileWrite = now;
                try
                {
                    var fraction = report.Fraction is { } f
                        ? f.ToString("0.####", CultureInfo.InvariantCulture)
                        : string.Empty;
                    var message = report.Message.Replace("\r", " ").Replace("\n", " ");
                    var body = fraction + "|" + (report.IsError ? "1" : "0") + "\n" + message;
                    var temp = path + ".tmp";
                    File.WriteAllText(temp, body, Encoding.UTF8);
                    File.Move(temp, path, overwrite: true);
                }
                catch
                {
                    // 进度文件仅用于引导器展示，写入失败不影响安装
                }
            }
        }

        try
        {
            if (args.Any(a => a.Equals("--help", StringComparison.OrdinalIgnoreCase) ||
                              a.Equals("-h", StringComparison.OrdinalIgnoreCase)))
            {
                Say("WindGird Plus 安装程序");
                Say("  --verify                         只验证内嵌载荷能否完整解开");
                Say("  --silent [--dir 路径] [--install-mode update|fresh] [--backup-dir 目录]");
                Say("           [--no-cert] [--no-desk] [--no-menu] [--launch]");
                Say("           [--progress-file 路径]  把实时进度写到文件，供 OTA 引导器显示");
                Say("  --uninstall [--dir 路径]");
                Say("  --restore-config 备份.bin        从 .bin 配置备份恢复用户配置");
                Say("  --backup-config 目录            立刻把当前用户配置备份为 .bin");
                Say("  For Development 版额外参数：");
                Say("    --accept-dev-risk          确认已知晓测试签名模式会导致部分游戏/反作弊无法运行");
                Say("    --accept-bitlocker-risk    BitLocker 开启时确认已备份恢复密钥（否则拒绝安装）");
                Say("  --dry-run                        仅探测系统环境并打印结果，不做任何修改（配合 --silent 使用）");
                return 0;
            }

            var options = new InstallOptions();
            var uninstall = args.Any(a => a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase));
            var verifyOnly = args.Any(a => a.Equals("--verify", StringComparison.OrdinalIgnoreCase));
            var dryRun = args.Any(a => a.Equals("--dry-run", StringComparison.OrdinalIgnoreCase));
            string? restorePath = null;
            string? backupPathArg = null;

            for (var i = 0; i < args.Length; i++)
            {
                switch (args[i].ToLowerInvariant())
                {
                    case "--dir" when i + 1 < args.Length:
                        options.TargetDir = args[++i];
                        break;
                    case "--install-mode" when i + 1 < args.Length:
                        options.InstallMode = args[++i].Trim().ToLowerInvariant() == "fresh" ? "fresh" : "update";
                        break;
                    case "--progress-file" when i + 1 < args.Length:
                        progressFile = args[++i];
                        break;
                    case "--backup-dir" when i + 1 < args.Length:
                        options.BackupDir = args[++i];
                        break;
                    case "--restore-config" when i + 1 < args.Length:
                        restorePath = args[++i];
                        break;
                    case "--backup-config" when i + 1 < args.Length:
                        backupPathArg = args[++i];
                        break;
                    case "--no-cert":
                        options.InstallCertificate = false;
                        break;
                    case "--no-desk":
                        options.DesktopShortcut = false;
                        break;
                    case "--no-menu":
                        options.StartMenuShortcut = false;
                        options.RegisterShellMenu = false;
                        break;
                    case "--launch":
                        options.LaunchAfter = true;
                        break;
                    case "--accept-dev-risk":
                        options.DevRiskAccepted = true;
                        break;
                    case "--accept-bitlocker-risk":
                        options.BitLockerRiskAccepted = true;
                        break;
                }
            }

            var progress = new InlineProgress<ProgressReport>(r =>
            {
                if (!string.IsNullOrEmpty(r.Message))
                {
                    Say($"[{DateTime.Now:HH:mm:ss}] {(r.Fraction is { } f ? $"{f * 100,5:0.0}% " : string.Empty)}{r.Message}");
                    WriteProgressFile(r);
                }
            });

            if (backupPathArg is not null)
            {
                var backup = UserDataBackup.Backup(backupPathArg, Say);
                Say($"配置备份成功：{backup.FilePath}（{backup.FileCount} 个文件，{backup.Bytes / 1024.0 / 1024.0:0.0} MB）。");
                return 0;
            }

            if (restorePath is not null)
            {
                var restored = UserDataBackup.Restore(restorePath, Say);
                Say($"配置恢复成功：{restored.FileCount} 个文件，{restored.Bytes / 1024.0 / 1024.0:0.0} MB（备份版本 {restored.AppVersion}，创建于 {restored.CreatedUtc}）。");
                return 0;
            }

            if (uninstall)
            {
                var ok = SetupEngine.Uninstall(options.TargetDir, progress);
                Say(ok ? "卸载完成。" : "卸载失败。");
                return ok ? 0 : 1;
            }

            if (verifyOnly)
            {
                if (Payload.HasExternalStage)
                {
                    var ext = Payload.ExternalStage!;
                    var appExt = Path.Combine(ext, "app");
                    var filesExt = Directory.Exists(appExt) ? Directory.GetFiles(appExt, "*", SearchOption.AllDirectories) : [];
                    Say($"外部安装文件：{ext}");
                    Say($"主程序文件数：{filesExt.Length}");
                    Say($"主程序存在：{File.Exists(Path.Combine(appExt, "WindGird.exe"))}");
                    Say($"证书存在：{File.Exists(Path.Combine(ext, "cert", "WindGird.cer"))}");
                    Say($"模型存在：{File.Exists(Path.Combine(appExt, "Assets", "availtr_v3.2_speedy.onnx"))}");
                    var devExt = DevEdition.IsDevStage(ext);
                    Say($"开发版标记：{devExt}");
                    if (devExt)
                    {
                        var driverOk = File.Exists(Path.Combine(ext, "driver", DevEdition.DriverFileName));
                        var devCertOk = File.Exists(Path.Combine(ext, "cert", DevEdition.DevCertFileName));
                        Say($"内核驱动存在：{driverOk}");
                        Say($"测试签名证书存在：{devCertOk}");
                        if (!driverOk || !devCertOk)
                        {
                            return 3;
                        }
                    }

                    return filesExt.Length > 0 && File.Exists(Path.Combine(appExt, "WindGird.exe")) ? 0 : 2;
                }

                var info = Payload.Locate();
                Say($"载荷：{info.SizeMb:0.0} MB @ offset {info.Offset}");

                var temp = Path.Combine(Path.GetTempPath(), "WindGirdSetupVerify", Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(temp);
                try
                {
                    var archive = Payload.SpillArchive(info, temp, null);
                    var size = new FileInfo(archive).Length;
                    Say($"切出载荷：{size / 1024d / 1024d:0.0} MB");

                    var sevenZip = Payload.ExtractSevenZip(temp);
                    var stage = Path.Combine(temp, "stage");
                    Payload.Decompress(sevenZip, archive, stage, Say);

                    var app = Path.Combine(stage, "app");
                    var files = Directory.Exists(app) ? Directory.GetFiles(app, "*", SearchOption.AllDirectories) : [];
                    Say($"解压后文件数：{files.Length}");
                    Say($"主程序存在：{File.Exists(Path.Combine(app, "WindGird.exe"))}");
                    Say($"证书存在：{File.Exists(Path.Combine(stage, "cert", "WindGird.cer"))}");
                    Say($"模型存在：{File.Exists(Path.Combine(app, "Assets", "availtr_v3.2_speedy.onnx"))}");
                    var devStage = DevEdition.IsDevStage(stage);
                    Say($"开发版标记：{devStage}");
                    if (devStage)
                    {
                        var driverOk = File.Exists(Path.Combine(stage, "driver", DevEdition.DriverFileName));
                        var devCertOk = File.Exists(Path.Combine(stage, "cert", DevEdition.DevCertFileName));
                        Say($"内核驱动存在：{driverOk}");
                        Say($"测试签名证书存在：{devCertOk}");
                        if (!driverOk || !devCertOk)
                        {
                            return 3;
                        }
                    }

                    return files.Length > 0 && File.Exists(Path.Combine(app, "WindGird.exe")) ? 0 : 2;
                }
                finally
                {
                    try { Directory.Delete(temp, true); } catch { }
                }
            }

            if (dryRun)
            {
                Say("dry-run：仅检测系统环境，不会写入、不会修改启动配置、不会安装任何文件。");
                var probe = DevEnvironmentProbe.Probe();
                Say("系统状态：" + probe.Summary);
                if (Payload.HasExternalStage)
                {
                    Say("开发版标记：" + DevEdition.IsDevStage(Payload.ExternalStage));
                }

                if (probe.BlockingReason is { } block)
                {
                    Say("阻断项：" + block);
                }

                foreach (var warning in probe.SoftWarnings)
                {
                    Say("风险提示：" + warning);
                }

                return 0;
            }

            if (Payload.HasExternalStage && DevEdition.IsDevStage(Payload.ExternalStage))
            {
                if (!options.DevRiskAccepted)
                {
                    Say("拒绝安装：这是 WindGird For Development（内核驱动 + 测试签名）安装包。");
                    Say("将开启测试签名并写入自定义 UEFI 引导项；安装过程中严禁断电或强制关机。");
                    Say("开启测试模式后，部分游戏与反作弊程序可能无法正常运行。");
                    Say("如确认继续，请在命令行显式追加 --accept-dev-risk（并确保已阅读 docs/WINDGIRD_FOR_DEVELOPMENT.md）。");
                    return 4;
                }

                if (!options.InstallCertificate)
                {
                    Say("拒绝安装：开发版必须安装测试签名证书链，不能使用 --no-cert。");
                    return 4;
                }
            }

            if (!SetupEngine.IsElevated && options.InstallCertificate)
            {
                Say("需要管理员权限：请以管理员身份运行，或去掉 --no-cert。");
                return 3;
            }

            Say($"开始静默安装（模式：{(options.IsFreshInstall ? "全新安装 fresh" : "更新安装 update")}）→ {options.TargetDir}");
            var result = SetupEngine.RunAsync(options, progress, CancellationToken.None).GetAwaiter().GetResult();
            Say(result.Success ? $"安装成功：{result.ExecutablePath}" : $"安装失败：{result.Message}");

            if (result.Success && options.LaunchAfter && File.Exists(result.ExecutablePath))
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(result.ExecutablePath)
                {
                    UseShellExecute = true,
                    WorkingDirectory = Path.GetDirectoryName(result.ExecutablePath)
                });
            }

            return result.Success ? 0 : 1;
        }
        finally
        {
            try { lock (gate) { File.WriteAllText(logPath, log.ToString(), Encoding.UTF8); } } catch { }
        }
    }

    private sealed class InlineProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}



