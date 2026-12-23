using System.Diagnostics;
using System.Globalization;
using Microsoft.Win32;

namespace WindGird.Setup.Services;

/// <summary>
/// “WindGird For Development”版（内核驱动 + 测试签名）的常量、路径与安装状态。
/// 普通版安装包里不存在 dev-edition.txt，因此所有开发版逻辑都是按载荷内容运行时启用的，
/// 同一份安装器代码可以同时产出普通安装包与开发版安装包。
/// </summary>
internal static class DevEdition
{
    public const string MarkerFileName = "dev-edition.txt";
    public const string DriverFileName = "WindGirdKernel.sys";
    public const string DriverServiceName = "WindGirdKernel";
    public const string DriverServiceDisplayName = "WindGird Kernel Monitor (Development)";
    public const string DevCertFileName = "WindGirdDev.cer";
    public const string DevCertSubjectHint = "CN=WindGird Dev Test Signing";

    public static string ProgramDataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WindGird");

    public static string StateFilePath => Path.Combine(ProgramDataDir, "dev-state.txt");

    public static string BcdBackupPath => Path.Combine(ProgramDataDir, "bcd-before-testsigning.txt");

    public static string DriverInstallPath
    {
        get
        {
            // 用环境变量而不是 SpecialFolder.System，便于在非 C 盘系统上也能正确落盘
            var sysRoot = Environment.GetEnvironmentVariable("SystemRoot")
                          ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return Path.Combine(sysRoot, "System32", "drivers", DriverFileName);
        }
    }

    public static string SystemExe(string name)
    {
        var sysRoot = Environment.GetEnvironmentVariable("SystemRoot")
                      ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var candidate = Path.Combine(sysRoot, "System32", name);
        return File.Exists(candidate) ? candidate : name;
    }

    /// <summary>载荷根目录里有没有开发版标记文件。</summary>
    public static bool IsDevStage(string? stageDir)
    {
        try
        {
            return !string.IsNullOrWhiteSpace(stageDir) &&
                   File.Exists(Path.Combine(stageDir!, MarkerFileName));
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>开发版安装状态：记录改动前的 testsigning 原值，供卸载/回滚精确恢复。</summary>
internal sealed class DevInstallState
{
    public string OriginalTestSigning { get; set; } = "unknown";   // on / off / unknown
    public bool TestSigningChanged { get; set; }
    public string DevCertThumbprint { get; set; } = string.Empty;
    public string InstalledAtUtc { get; set; } = string.Empty;
    public string DriverServiceName { get; set; } = DevEdition.DriverServiceName;

    public bool OriginalWasOff =>
        OriginalTestSigning.Equals("off", StringComparison.OrdinalIgnoreCase);

    public static DevInstallState? TryLoad()
    {
        try
        {
            var path = DevEdition.StateFilePath;
            if (!File.Exists(path))
            {
                return null;
            }

            var state = new DevInstallState();
            foreach (var raw in File.ReadAllLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(";"))
                {
                    continue;
                }

                var idx = line.IndexOf('=');
                if (idx <= 0)
                {
                    continue;
                }

                var key = line[..idx].Trim();
                var value = line[(idx + 1)..].Trim();
                switch (key.ToLowerInvariant())
                {
                    case "originaltestsigning":
                        state.OriginalTestSigning = value.ToLowerInvariant();
                        break;
                    case "testsigningchanged":
                        state.TestSigningChanged = value.Equals("true", StringComparison.OrdinalIgnoreCase) || value == "1";
                        break;
                    case "devcertthumbprint":
                        state.DevCertThumbprint = value;
                        break;
                    case "installedatutc":
                        state.InstalledAtUtc = value;
                        break;
                    case "driverservicename":
                        if (!string.IsNullOrWhiteSpace(value))
                        {
                            state.DriverServiceName = value;
                        }

                        break;
                }
            }

            return state;
        }
        catch
        {
            return null;
        }
    }

    public void Save()
    {
        Directory.CreateDirectory(DevEdition.ProgramDataDir);
        var lines = new[]
        {
            "# WindGird For Development 安装状态（卸载时据此恢复 testsigning，请勿手工修改）",
            "OriginalTestSigning=" + OriginalTestSigning,
            "TestSigningChanged=" + (TestSigningChanged ? "true" : "false"),
            "DevCertThumbprint=" + DevCertThumbprint,
            "InstalledAtUtc=" + InstalledAtUtc,
            "DriverServiceName=" + DriverServiceName
        };

        var tmp = DevEdition.StateFilePath + ".tmp";
        File.WriteAllLines(tmp, lines);
        File.Move(tmp, DevEdition.StateFilePath, true);
    }

    public static void DeleteState()
    {
        try
        {
            if (File.Exists(DevEdition.StateFilePath))
            {
                File.Delete(DevEdition.StateFilePath);
            }
        }
        catch
        {
            // 忽略
        }
    }
}

internal sealed record ProcResult(int ExitCode, string StdOut, string StdErr, bool TimedOut)
{
    public bool Ok => !TimedOut && ExitCode == 0;

    public string Combined =>
        string.Join(" ", new[] { StdOut, StdErr }.Where(s => !string.IsNullOrWhiteSpace(s))).Trim();
}

internal static class DevProcess
{
    /// <summary>无窗口运行系统命令，读取 stdout/stderr。任何异常都转成 ExitCode=-1 的结果。</summary>
    public static ProcResult Run(string fileName, IReadOnlyList<string> args, int timeoutMs = 20_000)
    {
        try
        {
            var psi = new ProcessStartInfo(fileName)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Environment.SystemDirectory
            };

            foreach (var arg in args)
            {
                psi.ArgumentList.Add(arg);
            }

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return new ProcResult(-1, string.Empty, "无法启动进程：" + fileName, false);
            }

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();

            if (!proc.WaitForExit(timeoutMs))
            {
                try
                {
                    proc.Kill(true);
                }
                catch
                {
                    // 忽略
                }

                return new ProcResult(-1, string.Empty, "命令执行超时：" + fileName, true);
            }

            // 等待异步读取收尾（进程退出后管道很快结束）
            Task.WaitAll(new Task[] { stdoutTask, stderrTask }, 3_000);
            var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : string.Empty;
            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
            return new ProcResult(proc.ExitCode, stdout, stderr, false);
        }
        catch (Exception ex)
        {
            return new ProcResult(-1, string.Empty, ex.Message, false);
        }
    }
}

internal sealed record DevEnvInfo(
    bool? SecureBoot,
    bool? BitLocker,
    bool? Hvci,
    bool TestSigningOn,
    bool DriverServiceExists,
    bool KernelDevicePresent)
{
    public static string Tri(bool? value) => value switch
    {
        true => "开启",
        false => "关闭",
        _ => "未知"
    };

    /// <summary>给界面/日志用的一段环境摘要。</summary>
    public string Summary =>
        $"安全启动：{Tri(SecureBoot)}　·　BitLocker：{Tri(BitLocker)}　·　内存完整性(HVCI)：{Tri(Hvci)}　·　" +
        $"当前 testsigning：{(TestSigningOn ? "已开启" : "未开启")}　·　内核驱动服务：{(DriverServiceExists ? "已存在" : "未安装")}";

    /// <summary>阻断安装的硬条件（只有安全启动开启是硬阻断）。</summary>
    public string? BlockingReason
    {
        get
        {
            if (SecureBoot == true)
            {
                return "检测到 Secure Boot（安全启动）已开启：Secure Boot 开启时 Windows 不会启用测试签名，也不会加载测试签名驱动。"
                       + "请先在 BIOS/UEFI 中关闭 Secure Boot（若系统盘开启了 BitLocker，请先备份恢复密钥、关闭后按提示输入恢复密钥）后再运行本安装程序。";
            }

            return null;
        }
    }

    /// <summary>非阻断但需要用户明确知晓的风险说明。</summary>
    public IReadOnlyList<string> SoftWarnings
    {
        get
        {
            var list = new List<string>();
            if (BitLocker == true)
            {
                list.Add("BitLocker 已开启：修改启动配置（bcdedit）后重启时，系统可能要求输入 BitLocker 恢复密钥。请确认你已备份恢复密钥，否则可能无法进入系统。");
            }

            if (Hvci == true)
            {
                list.Add("内核隔离 / 内存完整性（HVCI）已开启：HVCI 会拒绝加载测试签名驱动。需要先在“Windows 安全中心 → 设备安全性 → 内核隔离”中关闭“内存完整性”并重启，否则驱动无法加载。");
            }

            if (TestSigningOn)
            {
                list.Add("当前系统已经处于测试签名模式（testsigning=on）：可能是之前安装过开发版或其他测试驱动。本次安装不会修改该设置，卸载时也不会擅自关闭它。");
            }

            return list;
        }
    }
}

internal static class DevEnvironmentProbe
{
    /// <summary>只读探测当前系统状态，不修改任何配置。</summary>
    public static DevEnvInfo Probe()
    {
        return new DevEnvInfo(
            ProbeSecureBoot(),
            ProbeBitLocker(),
            ProbeHvci(),
            ProbeTestSigning(),
            ProbeDriverService(),
            ProbeKernelDevice());
    }

    public static bool? ProbeSecureBoot()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            if (key is null)
            {
                // 传统 BIOS 启动或系统不支持时没有这个键
                return false;
            }

            var value = key.GetValue("UEFISecureBootEnabled");
            if (value is int i)
            {
                return i != 0;
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    public static bool? ProbeHvci()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity");
            if (key is null)
            {
                return false;
            }

            var value = key.GetValue("Enabled");
            if (value is int i)
            {
                return i != 0;
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    public static bool? ProbeBitLocker()
    {
        // 用 PowerShell 的枚举值（On/Off 不受系统界面语言影响），比解析 manage-bde 本地化文本稳。
        try
        {
            var script =
                "$ErrorActionPreference='Stop'; try { " +
                "$v = Get-BitLockerVolume -MountPoint ($env:SystemDrive) -ErrorAction Stop; " +
                "if ($v.ProtectionStatus -eq 'On') { 'ON' } elseif ($v.ProtectionStatus -eq 'Off') { 'OFF' } else { 'UNKNOWN' } " +
                "} catch { 'UNKNOWN' }";
            var result = DevProcess.Run(
                DevEdition.SystemExe(@"WindowsPowerShell\v1.0\powershell.exe"),
                new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script },
                12_000);
            var text = result.StdOut.Trim().ToUpperInvariant();
            if (text.Contains("ON") && !text.Contains("UNKNOWN"))
            {
                return true;
            }

            if (text.Contains("OFF"))
            {
                return false;
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>读取当前启动项的 testsigning 值。读不到时按“已开启”保守处理。</summary>
    public static bool ProbeTestSigning()
    {
        var result = DevProcess.Run(
            DevEdition.SystemExe("bcdedit.exe"),
            new[] { "/enum", "{current}" },
            10_000);
        if (!result.Ok)
        {
            return false;
        }

        foreach (var raw in result.StdOut.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("testsigning", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var rest = line["testsigning".Length..].Trim().ToLowerInvariant();
            if (rest is "yes" or "on" or "true" or "1" or "是" or "开")
            {
                return true;
            }

            if (rest is "no" or "off" or "false" or "0" or "否" or "关" || rest.Length == 0)
            {
                return false;
            }

            // 有这一项但值无法识别：保守当作已开启（不会去动用户原有设置）
            return true;
        }

        return false;
    }

    public static string? GetTestSigningRaw()
    {
        var result = DevProcess.Run(
            DevEdition.SystemExe("bcdedit.exe"),
            new[] { "/enum", "{current}" },
            10_000);
        return result.Ok ? result.StdOut : null;
    }

    public static bool ProbeDriverService()
    {
        var result = DevProcess.Run(
            DevEdition.SystemExe("sc.exe"),
            new[] { "query", DevEdition.DriverServiceName },
            8_000);
        return result.Ok;
    }

    public static bool ProbeKernelDevice()
    {
        try
        {
            using var handle = CreateFile(
                @"\\.\WindGirdKernel",
                0,
                FileShare.ReadWrite,
                IntPtr.Zero,
                FileMode.Open,
                0,
                IntPtr.Zero);
            return !handle.IsInvalid;
        }
        catch
        {
            return false;
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode,
        SetLastError = true)]
    private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        FileShare dwShareMode,
        IntPtr lpSecurityAttributes,
        FileMode dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);
}