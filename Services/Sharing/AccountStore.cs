using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WindGird.UI.Services.Sharing;

/// <summary>一份已绑定的平台账户（令牌只以 DPAPI 密文落盘）。</summary>
public sealed class AccountRecord
{
    public string Provider { get; set; } = string.Empty;
    public string Login { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string AccessToken { get; set; } = string.Empty;
    public string RefreshToken { get; set; } = string.Empty;
    public DateTimeOffset ExpiresAt { get; set; } = DateTimeOffset.MaxValue;
    public string Scopes { get; set; } = string.Empty;
    public DateTimeOffset BoundAt { get; set; } = DateTimeOffset.Now;

    public bool IsExpired => ExpiresAt != DateTimeOffset.MaxValue && DateTimeOffset.Now >= ExpiresAt.AddMinutes(-2);
}

/// <summary>
/// 账户存储：%LOCALAPPDATA%\WindGird\accounts.dat，
/// 整块 JSON 用 DPAPI（CurrentUser）加密，换 Windows 账户或换机器都解不开。
/// </summary>
public static class AccountStore
{
    private static readonly string Dir = AppSettings.DataDirectory;
    private static readonly string FilePath = Path.Combine(Dir, "accounts.dat");
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("WindGird.Accounts.v1");
    private static readonly object Gate = new();
    private static Dictionary<string, AccountRecord>? _cache;

    public static event Action? Changed;

    private static Dictionary<string, AccountRecord> Load()
    {
        if (_cache is not null)
        {
            return _cache;
        }

        _cache = new Dictionary<string, AccountRecord>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (File.Exists(FilePath))
            {
                var cipher = File.ReadAllBytes(FilePath);
                var plain = ProtectedData.Unprotect(cipher, Entropy, DataProtectionScope.CurrentUser);
                var list = JsonSerializer.Deserialize<List<AccountRecord>>(plain) ?? [];
                foreach (var item in list)
                {
                    if (!string.IsNullOrWhiteSpace(item.Provider))
                    {
                        _cache[item.Provider] = item;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            AuditLog.Write("account", "load", false, ex.Message);
            _cache = new Dictionary<string, AccountRecord>(StringComparer.OrdinalIgnoreCase);
        }

        return _cache;
    }

    private static void Save()
    {
        try
        {
            Directory.CreateDirectory(Dir);
            var list = Load().Values.ToList();
            var plain = JsonSerializer.SerializeToUtf8Bytes(list);
            var cipher = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(FilePath, cipher);
        }
        catch (Exception ex)
        {
            AuditLog.Write("account", "save", false, ex.Message);
            throw new IOException("保存账户信息失败：" + ex.Message, ex);
        }

        Changed?.Invoke();
    }

    public static AccountRecord? Get(string provider)
    {
        lock (Gate)
        {
            return Load().TryGetValue(provider, out var record) ? record : null;
        }
    }

    public static bool Has(string provider) => Get(provider) is not null;

    public static void Set(AccountRecord record)
    {
        lock (Gate)
        {
            Load()[record.Provider] = record;
            Save();
        }
    }

    public static void Remove(string provider)
    {
        lock (Gate)
        {
            if (Load().Remove(provider))
            {
                Save();
            }
        }
    }

    public static void Reload()
    {
        lock (Gate)
        {
            _cache = null;
        }
    }

    public static void Clear()
    {
        lock (Gate)
        {
            Load().Clear();
            Save();
        }
    }
}