using System.Text;

namespace WindGird.Setup.Services;

/// <summary>
/// 安装器诊断日志。写到 %TEMP%\WindGirdSetup\setup.log 与 setup-crash.log，
/// 出现白屏/闪退时可以据此定位，不再“什么都没有”。
/// </summary>
internal static class SetupLog
{
    private static readonly object Gate = new();

    public static string DirectoryPath
    {
        get
        {
            var dir = Path.Combine(Path.GetTempPath(), "WindGirdSetup");
            try { System.IO.Directory.CreateDirectory(dir); } catch { }
            return dir;
        }
    }

    public static string LogPath => Path.Combine(DirectoryPath, "setup.log");
    public static string CrashPath => Path.Combine(DirectoryPath, "setup-crash.log");

    public static void Info(string message) => Write(LogPath, "INFO", message);

    public static void Error(string context, Exception? ex)
    {
        var sb = new StringBuilder();
        sb.Append(context);
        if (ex is not null)
        {
            sb.AppendLine();
            sb.Append(ex.GetType().FullName).Append(": ").AppendLine(ex.Message);
            sb.AppendLine(ex.StackTrace);
            if (ex.InnerException is not null)
            {
                sb.AppendLine("--- inner ---");
                sb.AppendLine(ex.InnerException.ToString());
            }
        }

        Write(CrashPath, "ERROR", sb.ToString());
    }

    private static void Write(string path, string level, string message)
    {
        try
        {
            var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] [{level}] {message}{Environment.NewLine}";
            lock (Gate)
            {
                File.AppendAllText(path, line, new UTF8Encoding(false));
            }
        }
        catch
        {
            // 日志失败不能影响安装
        }
    }
}