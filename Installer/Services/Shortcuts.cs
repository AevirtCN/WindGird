using System.Runtime.InteropServices;

namespace WindGird.Setup.Services;

/// <summary>
/// 快捷方式创建。用系统自带的 WScript.Shell COM 写 .lnk，
/// 不引入第三方库，也不去手写二进制的 ShellLink 结构。
/// </summary>
internal static class Shortcuts
{
    public static bool TryCreate(string lnkPath, string targetPath, string? arguments, string? workingDir, string? iconPath, out string error)
    {
        error = string.Empty;
        try
        {
            var type = Type.GetTypeFromProgID("WScript.Shell");
            if (type is null)
            {
                error = "系统没有注册 WScript.Shell，无法创建快捷方式。";
                return false;
            }

            dynamic shell = Activator.CreateInstance(type)!;
            dynamic link = shell.CreateShortcut(lnkPath);
            link.TargetPath = targetPath;
            link.Arguments = arguments ?? string.Empty;
            link.WorkingDirectory = workingDir ?? Path.GetDirectoryName(targetPath) ?? string.Empty;
            link.IconLocation = iconPath ?? targetPath;
            link.Description = "WindGird Plus · 本地恶意软件扫描引擎";
            link.Save();

            Marshal.FinalReleaseComObject(link);
            Marshal.FinalReleaseComObject(shell);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static string DesktopPath =>
        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);

    public static string CommonDesktopPath =>
        Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);

    public static string CommonProgramsPath =>
        Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);

    // 提权时装到“所有用户”开始菜单；普通权限时退到当前用户的开始菜单，
    // 否则会因为没有 ProgramData 写权限而直接失败。
    public static string StartMenuProgramsPath => SetupEngine.IsElevated
        ? Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms)
        : Environment.GetFolderPath(Environment.SpecialFolder.Programs);
}
