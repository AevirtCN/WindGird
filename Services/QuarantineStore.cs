using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WindGird.UI.Models;
using WindGird.UI.Services.Security;

namespace WindGird.UI.Services;

/// <summary>
/// 隔离区：文件本体用 AES-256-GCM 加密后存进 quarantine\files\&lt;id&gt;.wgq，
/// 索引整表同样加密（quarantine\index.wgi）。原文件在入库后被就地覆写再删除。
/// 没有主密钥（DPAPI 封装，绑定当前 Windows 用户）就无法还原任何隔离文件。
/// </summary>
public static class QuarantineStore
{
    private const string PurposeFile = "quarantine-file";
    private const string PurposeIndex = "quarantine-index";
    private const string IndexAad = "windgird-quarantine-index";

    private static readonly object Gate = new();
    private static List<QuarantineEntry>? _entries;

    public static string Root => Path.Combine(AppSettings.DataDirectory, "quarantine");
    public static string FilesDir => Path.Combine(Root, "files");
    private static string IndexPath => Path.Combine(Root, "index.wgi");

    public static event Action? Changed;

    public static IReadOnlyList<QuarantineEntry> Entries
    {
        get
        {
            lock (Gate)
            {
                return Load().OrderByDescending(e => e.QuarantinedAt).ToList();
            }
        }
    }

    public static long TotalBytes
    {
        get
        {
            lock (Gate)
            {
                return Load().Sum(e => e.SizeBytes);
            }
        }
    }

    private static string FilePathOf(string id) => Path.Combine(FilesDir, id + ".wgq");

    private static List<QuarantineEntry> Load()
    {
        if (_entries is not null)
        {
            return _entries;
        }

        _entries = [];
        try
        {
            if (File.Exists(IndexPath))
            {
                var plain = CryptoBox.OpenFile(IndexPath, PurposeIndex, IndexAad);
                _entries = JsonSerializer.Deserialize<List<QuarantineEntry>>(plain) ?? [];
            }
        }
        catch (Exception ex)
        {
            // 索引损坏不能连带把已隔离的文件弄丢：把它们挪到 corrupt 备份，索引重置
            AuditLog.Write("quarantine", "index-load", false, ex.Message);
            TryBackupCorruptIndex();
            _entries = [];
        }

        return _entries;
    }

    private static void TryBackupCorruptIndex()
    {
        try
        {
            if (File.Exists(IndexPath))
            {
                Directory.CreateDirectory(Path.Combine(Root, "corrupt"));
                File.Move(IndexPath, Path.Combine(Root, "corrupt", $"index-{DateTime.Now:yyyyMMddHHmmss}.wgi"), true);
            }
        }
        catch
        {
            // 备份失败不阻塞启动
        }
    }

    private static void Save()
    {
        var entries = _entries ?? [];
        var json = JsonSerializer.SerializeToUtf8Bytes(entries);
        CryptoBox.SealFile(IndexPath, json, PurposeIndex, IndexAad);
        Changed?.Invoke();
    }

    /// <summary>把文件加密入库，成功后销毁原文件。</summary>
    public static QuarantineEntry Quarantine(string path, double score, string note = "")
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("要隔离的文件不存在", path);
        }

        var info = new FileInfo(path);
        if (info.Length > 512L * 1024 * 1024)
        {
            throw new IOException("文件超过 512 MB，隔离区不接收（避免挤爆磁盘）");
        }

        lock (Gate)
        {
            var entries = Load();
            var data = File.ReadAllBytes(path);
            var sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
            var id = Guid.NewGuid().ToString("N")[..16];

            Directory.CreateDirectory(FilesDir);
            CryptoBox.SealFile(FilePathOf(id), data, PurposeFile, id);

            try
            {
                SecureDelete(path);
            }
            catch (Exception ex)
            {
                // 原文件删不掉就把刚写的密文撤掉，保持"要么隔离成功，要么什么都没变"
                TryDeleteContainer(id);
                AuditLog.Write("quarantine", path, false, ex.Message);
                throw new IOException($"文件已加密但原文件无法删除：{ex.Message}", ex);
            }

            var entry = new QuarantineEntry
            {
                Id = id,
                FileName = info.Name,
                OriginalPath = info.FullName,
                SizeBytes = data.Length,
                Sha256 = sha,
                Score = score,
                QuarantinedAt = DateTimeOffset.Now,
                Note = note
            };

            entries.Add(entry);
            Save();
            AuditLog.Write("quarantine", $"{info.FullName} -> {id}", true, $"sha256={sha}");
            try
            {
                if (score >= 0.9)
                {
                    WindGird.UI.Services.MindUp.MindUpService.Instance.RecordMaliciousConfirmed(info.Name, score);
                }
            }
            catch { }
            return entry;
        }
    }

    /// <summary>读取隔离区里解密后的原始样本字节（用于提交样本库），不会还原或改动条目。</summary>
    public static byte[] ReadBytes(string id)
    {
        lock (Gate)
        {
            var entries = Load();
            if (entries.All(e => e.Id != id))
            {
                throw new FileNotFoundException("隔离区里没有这条记录");
            }

            var container = FilePathOf(id);
            if (!File.Exists(container))
            {
                throw new FileNotFoundException("隔离文件缺失，无法读取样本");
            }

            return CryptoBox.OpenFile(container, PurposeFile, id);
        }
    }

    /// <summary>按 SHA-256 查找隔离条目（自动隔离后原文件已被移走时用它找样本）。</summary>
    public static QuarantineEntry? FindBySha256(string sha256)
    {
        if (string.IsNullOrWhiteSpace(sha256))
        {
            return null;
        }

        lock (Gate)
        {
            return Load().FirstOrDefault(e =>
                string.Equals(e.Sha256, sha256, StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>还原到原路径；若原路径已被占用，则在同目录生成 "名字 已还原.ext"。</summary>
    public static string Restore(string id, out string targetPath)
    {
        lock (Gate)
        {
            var entries = Load();
            var entry = entries.FirstOrDefault(e => e.Id == id)
                        ?? throw new FileNotFoundException("隔离区里没有这条记录");

            var container = FilePathOf(id);
            if (!File.Exists(container))
            {
                throw new FileNotFoundException("隔离文件缺失，无法还原");
            }

            var plain = CryptoBox.OpenFile(container, PurposeFile, id);

            var target = string.IsNullOrWhiteSpace(entry.OriginalPath)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), entry.FileName)
                : entry.OriginalPath;

            target = MakeUniquePath(target);
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllBytes(target, plain);

            entries.Remove(entry);
            TryDeleteContainer(id);
            Save();
            AuditLog.Write("quarantine", $"restore {id} -> {target}", true, string.Empty);

            targetPath = target;
            return target;
        }
    }

    public static void Delete(string id)
    {
        lock (Gate)
        {
            var entries = Load();
            var entry = entries.FirstOrDefault(e => e.Id == id);
            if (entry is null)
            {
                return;
            }

            entries.Remove(entry);
            TryDeleteContainer(id);
            Save();
            AuditLog.Write("quarantine", $"delete {id}", true, entry.FileName);
        }
    }

    public static void PurgeAll()
    {
        lock (Gate)
        {
            var entries = Load();
            foreach (var e in entries.ToList())
            {
                TryDeleteContainer(e.Id);
            }

            entries.Clear();
            Save();
            AuditLog.Write("quarantine", "purge-all", true, string.Empty);
        }
    }

    private static string MakeUniquePath(string path)
    {
        if (!File.Exists(path))
        {
            return path;
        }

        var dir = Path.GetDirectoryName(path) ?? string.Empty;
        var name = Path.GetFileNameWithoutExtension(path);
        var ext = Path.GetExtension(path);

        for (var i = 1; i < 1000; i++)
        {
            var candidate = Path.Combine(dir, $"{name} 已还原{(i == 1 ? string.Empty : " " + i)}{ext}");
            if (!File.Exists(candidate))
            {
                return candidate;
            }
        }

        return Path.Combine(dir, $"{name} 已还原-{Guid.NewGuid():N}{ext}");
    }

    private static void TryDeleteContainer(string id)
    {
        try
        {
            var p = FilePathOf(id);
            if (File.Exists(p))
            {
                Overwrite(p);
                File.Delete(p);
            }
        }
        catch
        {
            // 密文残留不影响正确性（没有密钥读不出内容）
        }
    }

    /// <summary>尽量覆写再删：≤64 MB 全量随机覆写，更大的只覆写首尾各 1 MB。</summary>
    private static void SecureDelete(string path)
    {
        var info = new FileInfo(path);
        if ((info.Attributes & FileAttributes.ReadOnly) != 0)
        {
            info.Attributes &= ~FileAttributes.ReadOnly;
        }

        Overwrite(path);
        File.Delete(path);

        if (File.Exists(path))
        {
            throw new IOException("文件仍存在（可能被占用或被安全软件保护）");
        }
    }

    private static void Overwrite(string path)
    {
        try
        {
            var info = new FileInfo(path);
            var length = info.Length;
            if (length == 0)
            {
                return;
            }

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
            if (length <= 64L * 1024 * 1024)
            {
                var buffer = RandomNumberGenerator.GetBytes((int)Math.Min(length, 1024 * 1024));
                var remaining = length;
                while (remaining > 0)
                {
                    var take = (int)Math.Min(buffer.Length, remaining);
                    fs.Write(buffer, 0, take);
                    remaining -= take;
                }
            }
            else
            {
                var buffer = RandomNumberGenerator.GetBytes(1024 * 1024);
                fs.Write(buffer, 0, buffer.Length);
                fs.Seek(-buffer.Length, SeekOrigin.End);
                fs.Write(buffer, 0, buffer.Length);
            }

            fs.Flush(true);
        }
        catch
        {
            // 覆写失败（只读卷、权限）时退化为普通删除
        }
    }
}