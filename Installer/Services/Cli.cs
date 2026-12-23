using System.Text;

namespace WindGird.Setup.Services;

/// <summary>
/// 命令行模式：给脚本化部署和无人值守验证用。
///   WindGirdSetup.exe --verify                 检查载荷能否解开（不写系统、不需要管理员）
///   WindGirdSetup.exe --silent [--dir 路径] [--no-cert] [--no-desk] [--no-menu] [--launch]
///   WindGirdSetup.exe --uninstall [--dir 路径]
/// 所有输出同时写到 %TEMP%\WindGirdSetup-cli.log，方便拿日志排查。
/// </summary>
internal static class Cli
{
    public static int Run(string[] args)
    {
        var mode = args[0].ToLowerInvariant();
        var log = new StringBuilder();
        var logPath = Path.Combine(Path.GetTempPath(), "WindGirdSetup-cli.log");

        void Say(string message)
        {
            Console.WriteLine(message);
            log.AppendLine(message);
        }

        try
        {
            if (mode is "--help" or "-h")
            {
                Say("WindGird Plus 安装程序");
                Say("  --verify                         只验证内嵌载荷能否完整解开");
                Say("  --silent [--dir 路径] [--no-cert] [--no-desk] [--no-menu] [--launch]");
                Say("  --uninstall [--dir 路径]");
                return 0;
            }

            var options = new InstallOptions();
            var verifyOnly = mode == "--verify";
            var uninstall = mode == "--uninstall";

            for (var i = 1; i < args.Length; i++)
            {
                switch (args[i].ToLowerInvariant())
                {
                    case "--dir" when i + 1 < args.Length:
                        options.TargetDir = args[++i];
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
                }
            }

            var progress = new Progress<ProgressReport>(r =>
            {
                if (!string.IsNullOrEmpty(r.Message))
                {
                    Say($"[{DateTime.Now:HH:mm:ss}] {(r.Fraction is { } f ? $"{f * 100,5:0.0}% " : string.Empty)}{r.Message}");
                }
            });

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
                    return files.Length > 0 && File.Exists(Path.Combine(app, "WindGird.exe")) ? 0 : 2;
                }
                finally
                {
                    try { Directory.Delete(temp, true); } catch { }
                }
            }

            if (!SetupEngine.IsElevated && options.InstallCertificate)
            {
                Say("需要管理员权限：请以管理员身份运行，或去掉 --no-cert。");
                return 3;
            }

            Say($"开始静默安装 → {options.TargetDir}");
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
            try { File.WriteAllText(logPath, log.ToString(), Encoding.UTF8); } catch { }
        }
    }
}
