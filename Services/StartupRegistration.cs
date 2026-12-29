using System.Diagnostics;
using Microsoft.Win32;

namespace WindGird.UI.Services;

/// <summary>开机自启注册（当前用户 Run 项，不需要管理员权限）。</summary>
public static class StartupRegistration
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupApprovedPath = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string ValueName = "WindGirdPlus";

    /// <summary>解析当前安装中应该被开机启动的 WindGird.exe（兼容主程序与 WPF OOBE 子目录）。</summary>
    public static string? ResolveExecutablePath()
    {
        var candidates = new List<string>();
        var baseDir = AppDomain.CurrentDomain.BaseDirectory;
        if (!string.IsNullOrWhiteSpace(baseDir))
        {
            candidates.Add(Path.Combine(baseDir, "WindGird.exe"));
            try { candidates.Add(Path.GetFullPath(Path.Combine(baseDir, "..", "WindGird.exe"))); } catch { }
        }

        try
        {
            var main = Process.GetCurrentProcess().MainModule?.FileName;
            if (!string.IsNullOrWhiteSpace(main))
            {
                if (string.Equals(Path.GetFileName(main), "WindGird.exe", StringComparison.OrdinalIgnoreCase))
                {
                    candidates.Insert(0, main);
                }
                else
                {
                    var dir = Path.GetDirectoryName(main);
                    if (!string.IsNullOrWhiteSpace(dir))
                    {
                        candidates.Add(Path.Combine(dir, "WindGird.exe"));
                        try { candidates.Add(Path.GetFullPath(Path.Combine(dir, "..", "WindGird.exe"))); } catch { }
                    }
                }
            }
        }
        catch
        {
            // 取当前进程路径失败时继续用目录候选
        }

        foreach (var candidate in candidates)
        {
            try
            {
                if (File.Exists(candidate))
                {
                    return Path.GetFullPath(candidate);
                }
            }
            catch
            {
                // 忽略非法路径候选
            }
        }

        return null;
    }

    private static string? ReadRegisteredValue()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath);
            return (key?.GetValue(ValueName) as string)?.Trim();
        }
        catch
        {
            return null;
        }
    }

    private static string? ParseRegisteredExe(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var raw = value!.Trim();
        if (raw.StartsWith("\"", StringComparison.Ordinal))
        {
            var end = raw.IndexOf('"', 1);
            if (end > 1)
            {
                return raw.Substring(1, end - 1);
            }
        }

        return raw;
    }

    private static bool IsStartupApprovedDisabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(StartupApprovedPath);
            if (key?.GetValue(ValueName) is byte[] raw && raw.Length > 0)
            {
                // Windows 在“启动应用”里被用户/系统禁用时写入首字节 03；02/06 为启用。
                return raw[0] == 3;
            }
        }
        catch
        {
            // 读取失败按未禁用处理
        }

        return false;
    }

    private static void ClearStartupApproved()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(StartupApprovedPath, writable: true);
            key?.DeleteValue(ValueName, throwOnMissingValue: false);
        }
        catch
        {
            // 没有该键或没有写权限时忽略
        }
    }

    public static bool IsEnabled()
    {
        try
        {
            var value = ReadRegisteredValue();
            var path = ParseRegisteredExe(value);
            if (string.IsNullOrWhiteSpace(path))
            {
                return false;
            }

            path = Environment.ExpandEnvironmentVariables(path!);
            if (!File.Exists(path))
            {
                return false;
            }

            var expected = ResolveExecutablePath();
            if (!string.IsNullOrWhiteSpace(expected) &&
                !string.Equals(Path.GetFullPath(path), Path.GetFullPath(expected), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return !IsStartupApprovedDisabled();
        }
        catch
        {
            return false;
        }
    }

    public static void Apply(bool enabled)
    {
        if (enabled) Register();
        else Unregister();
    }

    public static void Register()
    {
        var exe = ResolveExecutablePath();
        if (string.IsNullOrWhiteSpace(exe))
        {
            throw new InvalidOperationException("找不到 WindGird.exe，无法注册开机自启。");
        }

        var expected = "\"" + exe + "\"";
        using (var key = Registry.CurrentUser.CreateSubKey(RunKeyPath))
        {
            if (key is null) throw new InvalidOperationException("无法写入当前用户启动项注册表。");
            key.SetValue(ValueName, expected, RegistryValueKind.String);
            var written = key.GetValue(ValueName) as string;
            if (!string.Equals(written, expected, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("开机自启注册表写入后回读不一致。");
            }
        }

        // 清理 Windows“启动应用”的禁用标记，否则 Run 项存在也不会启动。
        ClearStartupApproved();
    }

    /// <summary>开机自启自愈：修复被删除、路径过期或被系统启动管理禁用的注册项。</summary>
    public static bool Ensure()
    {
        try
        {
            if (!IsEnabled())
            {
                Register();
            }

            return true;
        }
        catch (Exception ex)
        {
            try { AuditLog.Write("startup", "ensure-failed", false, ex.Message); } catch { }
            return false;
        }
    }

    public static void Unregister()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
            key?.DeleteValue(ValueName, throwOnMissingValue: false);
        }
        catch
        {
            // ignore
        }

        ClearStartupApproved();
    }
}
