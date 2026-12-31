using System.Security.Cryptography;
using System.Text.Json;
using WindGird.UI.Models;
using WindGird.UI.Services.Security;

namespace WindGird.UI.Services;

/// <summary>信任区：整表加密落盘，只按 SHA-256 命中（路径仅作展示，绝不作为放行依据）。</summary>
public static class TrustStore
{
    private const string Purpose = "trust-list";
    private const string Aad = "windgird-trust-list";

    private static readonly object Gate = new();
    private static List<TrustEntry>? _entries;

    private static string FilePath => Path.Combine(AppSettings.DataDirectory, "trust.wgt");

    public static event Action? Changed;

    public static IReadOnlyList<TrustEntry> Entries
    {
        get
        {
            lock (Gate)
            {
                return Load().OrderByDescending(e => e.AddedAt).ToList();
            }
        }
    }

    private static List<TrustEntry> Load()
    {
        if (_entries is not null)
        {
            return _entries;
        }

        _entries = [];
        try
        {
            if (File.Exists(FilePath))
            {
                var plain = CryptoBox.OpenFile(FilePath, Purpose, Aad);
                _entries = JsonSerializer.Deserialize<List<TrustEntry>>(plain) ?? [];
            }
        }
        catch (Exception ex)
        {
            AuditLog.Write("trust", "load", false, ex.Message);
            _entries = [];
        }

        return _entries;
    }

    private static void Save()
    {
        CryptoBox.SealFile(FilePath, JsonSerializer.SerializeToUtf8Bytes(_entries ?? []), Purpose, Aad);
        Changed?.Invoke();
    }

    /// <summary>信任区是否有任何条目（全盘扫描时用来跳过无意义的逐文件哈希）。</summary>
    public static bool HasAny
    {
        get
        {
            lock (Gate)
            {
                return Load().Count > 0;
            }
        }
    }

    public static bool IsTrusted(string sha256, string path)
    {
        lock (Gate)
        {
            return Load().Any(e => e.Matches(sha256, path));
        }
    }

    public static TrustEntry Add(string sha256, string path, string fileName, double score, string note = "")
    {
        lock (Gate)
        {
            var entries = Load();
            var existing = entries.FirstOrDefault(e =>
                string.Equals(e.Sha256, sha256, StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
            {
                return existing;
            }

            var entry = new TrustEntry
            {
                Sha256 = sha256,
                Path = path,
                FileName = fileName,
                Score = score,
                AddedAt = DateTimeOffset.Now,
                Note = note
            };

            entries.Add(entry);
            Save();
            AuditLog.Write("trust", $"add {fileName}", true, $"sha256={sha256}");
            try
            {
                if (score >= 0.5)
                {
                    WindGird.UI.Services.MindUp.MindUpService.Instance.RecordFalsePositive(fileName, score);
                }
            }
            catch { }
            return entry;
        }
    }

    public static void Remove(string sha256)
    {
        lock (Gate)
        {
            var entries = Load();
            var entry = entries.FirstOrDefault(e =>
                string.Equals(e.Sha256, sha256, StringComparison.OrdinalIgnoreCase));
            if (entry is null)
            {
                return;
            }

            entries.Remove(entry);
            Save();
            AuditLog.Write("trust", $"remove {entry.FileName}", true, $"sha256={sha256}");
        }
    }

    public static void Clear()
    {
        lock (Gate)
        {
            Load().Clear();
            Save();
            AuditLog.Write("trust", "clear-all", true, string.Empty);
        }
    }

    public static string ComputeSha256File(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 81920, FileOptions.SequentialScan);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }
}