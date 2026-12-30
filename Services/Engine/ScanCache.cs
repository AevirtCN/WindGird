using System.Text.Json;
using System.Text.Json.Serialization;
using WindGird.UI.Services;

namespace WindGird.UI.Services.Engine;

/// <summary>增量扫描缓存里的一条记录（只缓存"干净"结果，恶意/可疑项每次都会重新分析）。</summary>
public sealed class TrustedCacheEntry
{
    public string Path { get; set; } = string.Empty;
    public long Size { get; set; }
    public long LastWriteTicks { get; set; }
    public string Thumbprint { get; set; } = string.Empty;
    public string Signer { get; set; } = string.Empty;
    public DateTimeOffset CachedAt { get; set; } = DateTimeOffset.Now;
}

public sealed class ScanCacheEntry
{
    public string Path { get; set; } = string.Empty;
    public long Size { get; set; }
    public long LastWriteTicks { get; set; }
    public string ModelId { get; set; } = string.Empty;
    public double Threshold { get; set; }
    public string Policy { get; set; } = string.Empty;
    public double Score { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public DateTimeOffset CachedAt { get; set; } = DateTimeOffset.Now;
}

/// <summary>
/// 增量扫描缓存：把"在这个模型 / 阈值 / 策略下已经判定为安全"的文件记下来。
/// 下次扫描时路径、大小、修改时间、模型、阈值与检测策略全部一致就直接跳过，不用重新读盘和跑 ONNX。
/// 缓存只保存在本机 %LOCALAPPDATA%\WindGird\scan-cache.json，不会上传。
/// </summary>
public static class ScanCache
{
    private const int SchemaVersion = 1;
    private const int MaxEntries = 60000;
    private static readonly object Gate = new();
    private static readonly string FilePath = System.IO.Path.Combine(AppSettings.DataDirectory, "scan-cache.json");
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private static Dictionary<string, ScanCacheEntry>? _entries;
    private static Dictionary<string, TrustedCacheEntry>? _trusted;
    private static bool _dirty;

    private sealed class CacheFile
    {
        public int SchemaVersion { get; set; } = ScanCache.SchemaVersion;
        public Dictionary<string, ScanCacheEntry> Entries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, TrustedCacheEntry> Trusted { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private static void EnsureLoadedCore()
    {
        if (_entries is not null && _trusted is not null)
        {
            return;
        }

        var entries = new Dictionary<string, ScanCacheEntry>(StringComparer.OrdinalIgnoreCase);
        var trusted = new Dictionary<string, TrustedCacheEntry>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (File.Exists(FilePath))
            {
                var file = JsonSerializer.Deserialize<CacheFile>(File.ReadAllText(FilePath), JsonOptions);
                if (file is { SchemaVersion: SchemaVersion, Entries: not null })
                {
                    foreach (var kv in file.Entries)
                    {
                        if (kv.Value is not null && !string.IsNullOrWhiteSpace(kv.Key))
                        {
                            entries[kv.Key] = kv.Value;
                        }
                    }

                    if (file.Trusted is not null)
                    {
                        foreach (var kv in file.Trusted)
                        {
                            if (kv.Value is not null && !string.IsNullOrWhiteSpace(kv.Key))
                            {
                                trusted[kv.Key] = kv.Value;
                            }
                        }
                    }
                }
            }
        }
        catch
        {
            // 缓存损坏不阻止扫描，重新建一份即可
        }

        _entries = entries;
        _trusted = trusted;
    }

    private static Dictionary<string, ScanCacheEntry> EnsureLoaded()
    {
        EnsureLoadedCore();
        return _entries!;
    }

    private static Dictionary<string, TrustedCacheEntry> EnsureTrustedLoaded()
    {
        EnsureLoadedCore();
        return _trusted!;
    }

    /// <summary>信任签名缓存：同一路径、大小、修改时间与钉死证书指纹都没变时，不再重复跑 WinVerifyTrust。</summary>
    public static bool TryGetTrusted(string path, long size, long lastWriteTicks, string pinnedThumbprint, out string signer)
    {
        lock (Gate)
        {
            var trusted = EnsureTrustedLoaded();
            if (trusted.TryGetValue(path, out var cached) &&
                cached.Size == size &&
                cached.LastWriteTicks == lastWriteTicks &&
                string.Equals(cached.Thumbprint, pinnedThumbprint, StringComparison.OrdinalIgnoreCase))
            {
                signer = cached.Signer;
                return true;
            }
        }

        signer = string.Empty;
        return false;
    }

    public static void PutTrusted(string path, long size, long lastWriteTicks, string pinnedThumbprint, string signer)
    {
        lock (Gate)
        {
            var trusted = EnsureTrustedLoaded();
            trusted[path] = new TrustedCacheEntry
            {
                Path = path,
                Size = size,
                LastWriteTicks = lastWriteTicks,
                Thumbprint = pinnedThumbprint ?? string.Empty,
                Signer = signer ?? string.Empty,
                CachedAt = DateTimeOffset.Now
            };
            _dirty = true;
        }
    }

    public static bool TryGetClean(
        string path,
        long size,
        long lastWriteTicks,
        string modelId,
        double threshold,
        string policy,
        out ScanCacheEntry entry)
    {
        lock (Gate)
        {
            var entries = EnsureLoaded();
            if (entries.TryGetValue(path, out var cached) &&
                cached.Size == size &&
                cached.LastWriteTicks == lastWriteTicks &&
                string.Equals(cached.ModelId, modelId, StringComparison.OrdinalIgnoreCase) &&
                Math.Abs(cached.Threshold - threshold) < 0.0000001 &&
                string.Equals(cached.Policy, policy, StringComparison.Ordinal))
            {
                entry = cached;
                return true;
            }
        }

        entry = new ScanCacheEntry();
        return false;
    }

    public static void PutClean(
        string path,
        long size,
        long lastWriteTicks,
        string modelId,
        double threshold,
        string policy,
        double score,
        string sha256)
    {
        lock (Gate)
        {
            var entries = EnsureLoaded();
            entries[path] = new ScanCacheEntry
            {
                Path = path,
                Size = size,
                LastWriteTicks = lastWriteTicks,
                ModelId = modelId,
                Threshold = threshold,
                Policy = policy,
                Score = score,
                Sha256 = sha256 ?? string.Empty,
                CachedAt = DateTimeOffset.Now
            };
            _dirty = true;
        }
    }

    /// <summary>清空缓存（设置页 / 排查时使用）。</summary>
    public static void Clear()
    {
        lock (Gate)
        {
            _entries = new Dictionary<string, ScanCacheEntry>(StringComparer.OrdinalIgnoreCase);
            _trusted = new Dictionary<string, TrustedCacheEntry>(StringComparer.OrdinalIgnoreCase);
            _dirty = true;
        }
    }

    public static int Count
    {
        get
        {
            lock (Gate)
            {
                return EnsureLoaded().Count;
            }
        }
    }

    /// <summary>扫描结束时落盘。写失败不影响扫描结果。</summary>
    public static void Save()
    {
        try
        {
            lock (Gate)
            {
                EnsureLoadedCore();
                if (!_dirty || _entries is null)
                {
                    return;
                }

                if (_entries.Count > MaxEntries)
                {
                    var keep = _entries.OrderByDescending(kv => kv.Value.CachedAt).Take(MaxEntries).ToList();
                    _entries = keep.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
                }

                var trusted = EnsureTrustedLoaded();
                if (trusted.Count > MaxEntries)
                {
                    var keepTrusted = trusted.OrderByDescending(kv => kv.Value.CachedAt).Take(MaxEntries).ToList();
                    _trusted = keepTrusted.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
                    trusted = _trusted;
                }

                Directory.CreateDirectory(AppSettings.DataDirectory);
                var file = new CacheFile { SchemaVersion = SchemaVersion, Entries = _entries, Trusted = trusted };
                var json = JsonSerializer.Serialize(file, JsonOptions);
                var tmp = FilePath + ".tmp";
                File.WriteAllText(tmp, json);
                File.Move(tmp, FilePath, overwrite: true);
                _dirty = false;
            }
        }
        catch
        {
            // 缓存写盘失败时忽略，下次扫描重新计算即可
        }
    }
}