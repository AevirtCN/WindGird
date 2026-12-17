using System.Security.Cryptography;
using System.Text;

namespace WindGird.Service;

/// <summary>
/// 授权关闭通道：服务持有 ProgramData 下的 32 字节密钥（ACL 只给 SYSTEM 和 Administrators），
/// 客户端只有在能读取该密钥（即具备管理员权限）时才能生成合法票据。
/// 票据 = Base64Url(HMACSHA256(key, "stop|过期时间戳")) + "." + 过期时间戳
/// </summary>
internal static class ControlChannel
{
    public static string ControlDir { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WindGird", "control");

    public static string KeyPath => Path.Combine(ControlDir, "service.key");

    public static string TicketPath => Path.Combine(ControlDir, "stop.ticket");

    public static string LogPath => Path.Combine(ControlDir, "service.log");

    public static byte[] EnsureKey()
    {
        Directory.CreateDirectory(ControlDir);

        if (!File.Exists(KeyPath))
        {
            var key = RandomNumberGenerator.GetBytes(32);
            File.WriteAllBytes(KeyPath, key);
            HardenAcl();
        }

        return File.ReadAllBytes(KeyPath);
    }

    /// <summary>用 icacls 去掉继承，只留 SYSTEM / Administrators，普通用户读不到密钥。</summary>
    private static void HardenAcl()
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "icacls.exe",
                Arguments = $"\"{ControlDir}\" /inheritance:r /grant:r \"SYSTEM:(OI)(CI)F\" \"Administrators:(OI)(CI)F\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = System.Diagnostics.Process.Start(psi);
            p?.WaitForExit(5000);
        }
        catch
        {
            // ACL 收紧失败不阻断服务，只是降低一层保护
        }
    }

    public static string CreateTicket(byte[] key, TimeSpan validFor)
    {
        var expiry = DateTimeOffset.UtcNow.Add(validFor).ToUnixTimeSeconds();
        var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes($"stop|{expiry}"));
        return $"{Convert.ToBase64String(mac).Replace('+', '-').Replace('/', '_').TrimEnd('=')}.{expiry}";
    }

    public static bool VerifyTicket(string content, byte[] key)
    {
        var parts = content.Trim().Split('.');
        if (parts.Length != 2 || !long.TryParse(parts[1], out var expiry))
        {
            return false;
        }

        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() > expiry)
        {
            return false;
        }

        var expected = CreateTicketCore(key, expiry);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(expected),
            Encoding.UTF8.GetBytes(content.Trim()));
    }

    private static string CreateTicketCore(byte[] key, long expiry)
    {
        var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes($"stop|{expiry}"));
        return $"{Convert.ToBase64String(mac).Replace('+', '-').Replace('/', '_').TrimEnd('=')}.{expiry}";
    }

    public static void Log(string message)
    {
        try
        {
            Directory.CreateDirectory(ControlDir);
            File.AppendAllText(LogPath, $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}  {message}{Environment.NewLine}");
        }
        catch
        {
            // 日志失败不影响主流程
        }
    }
}