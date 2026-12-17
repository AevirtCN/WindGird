using Microsoft.Win32;

namespace WindGird.UI.Services;

/// <summary>
/// 资源管理器右键菜单集成。
/// 只写 HKCU（当前用户），不需要管理员、不改系统文件关联，注销时把写进去的键删干净。
/// 注册后任意文件 / 文件夹右键会多一项“用 WindGird 扫描”，
/// 命令是 <c>WindGird.exe --scan "&lt;路径&gt;"</c>，路径原样交给主程序，不在命令行里做任何解析。
/// </summary>
public static class ShellIntegration
{
    private const string VerbKey = "WindGird.Scan";
    private const string MenuText = "用 WindGird 扫描";

    private static readonly string[] VerbRoots =
    [
        @"Software\Classes\*\shell\" + VerbKey,          // 所有文件
        @"Software\Classes\Directory\shell\" + VerbKey   // 文件夹
    ];

    public static string ExecutablePath => Path.Combine(AppContext.BaseDirectory, "WindGird.exe");

    /// <summary>当前用户是否已经挂上右键菜单（以“文件”那一项为准）。</summary>
    public static bool IsRegistered
    {
        get
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(VerbRoots[0]);
                return key is not null;
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>挂上右键菜单。重复调用是幂等的。</summary>
    public static void Register()
    {
        var exe = ExecutablePath;
        if (!File.Exists(exe))
        {
            throw new FileNotFoundException("找不到 WindGird.exe，无法注册右键菜单。", exe);
        }

        foreach (var root in VerbRoots)
        {
            using var verb = Registry.CurrentUser.CreateSubKey(root, true)
                ?? throw new InvalidOperationException($"无法创建注册表键：HKCU\\{root}");

            verb.SetValue(null, MenuText, RegistryValueKind.String);
            verb.SetValue("Icon", exe, RegistryValueKind.String);

            using var command = verb.CreateSubKey("command", true)
                ?? throw new InvalidOperationException($"无法创建注册表键：HKCU\\{root}\\command");
            command.SetValue(null, $"\"{exe}\" --scan \"%1\"", RegistryValueKind.String);
        }

        AuditLog.Write("shell", "register", true, string.Join(";", VerbRoots));
    }

    /// <summary>移除右键菜单。没注册过也不报错。</summary>
    public static void Unregister()
    {
        foreach (var root in VerbRoots)
        {
            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(root, false);
            }
            catch (Exception ex)
            {
                AuditLog.Write("shell", "unregister", false, $"{root} {ex.Message}");
                throw;
            }
        }

        AuditLog.Write("shell", "unregister", true, string.Join(";", VerbRoots));
    }
}
