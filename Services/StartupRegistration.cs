using Microsoft.Win32;

namespace WindGird.UI.Services;

/// <summary>开机自启注册（当前用户 Run 项，不需要管理员权限）。</summary>
public static class StartupRegistration
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "WindGirdPlus";

    public static bool IsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath);
            var value = key?.GetValue(ValueName) as string;
            return !string.IsNullOrWhiteSpace(value);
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
        var baseDir = AppDomain.CurrentDomain.BaseDirectory;
        var exe = Path.Combine(baseDir, "WindGird.exe");
        if (!File.Exists(exe))
        {
            // OOBE 运行在 WpfHost 子目录（或开发时的 Wpf\bin 下），开机自启应指向主程序而不是 WPF 宿主。
            var parent = Path.GetFullPath(Path.Combine(baseDir, "..", "WindGird.exe"));
            if (File.Exists(parent)) exe = parent;
        }
        if (!File.Exists(exe))
        {
            try { exe = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName ?? exe; } catch { }
        }
        using var key = Registry.CurrentUser.CreateSubKey(RunKeyPath);
        if (key is null) throw new InvalidOperationException("无法写入当前用户启动项注册表。");
        key.SetValue(ValueName, "\"" + exe + "\"");
    }

    public static void Unregister()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
        key?.DeleteValue(ValueName, throwOnMissingValue: false);
    }
}