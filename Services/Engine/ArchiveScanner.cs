using System.Diagnostics;
using System.Text;

namespace WindGird.UI.Services.Engine;

public sealed class ArchiveEntry
{
    public string Path { get; init; } = string.Empty;
    public long Size { get; init; }
    public bool Encrypted { get; init; }
}

public sealed class ArchiveListResult
{
    public bool Ok { get; init; }
    public string Error { get; init; } = string.Empty;
    public bool HasEncryptedEntries { get; init; }
    public List<ArchiveEntry> Entries { get; init; } = [];
    public long TotalBytes { get; init; }
    public int FileCount => Entries.Count;
}

/// <summary>
/// 内嵌 7-Zip 内核（7z.exe + 7z.dll）的压缩包扫描器：
/// 先用 `l -slt` 列目录并检查体积/加密，再解包到临时目录交给扫描引擎，用完即删。
/// 解包进程不弹窗、不联网、单线程（避免解包抢满 CPU）。
/// </summary>
public static class ArchiveScanner
{
    public static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso",
        ".jar", ".war", ".apk", ".lzma", ".zipx", ".arj", ".lzh", ".wim", ".swm", ".z"
    };

    public static bool IsArchive(string ext) => Extensions.Contains(ext);

    public static string? Resolve7zPath()
    {
        var baseDir = AppContext.BaseDirectory;
        var candidates = new List<string>
        {
            Path.Combine(baseDir, "Assets", "7z.exe"),
            Path.Combine(baseDir, "7z.exe"),
            Path.Combine(baseDir, "Installer", "Assets", "7z.exe")
        };

        // 开发期：从输出目录往上找 Installer\Assets\7z.exe
        var dir = new DirectoryInfo(baseDir);
        for (var i = 0; i < 6 && dir is not null; i++)
        {
            candidates.Add(Path.Combine(dir.FullName, "Installer", "Assets", "7z.exe"));
            candidates.Add(Path.Combine(dir.FullName, "Assets", "7z.exe"));
            dir = dir.Parent;
        }

        return candidates.FirstOrDefault(File.Exists);
    }

    public static bool IsAvailable => Resolve7zPath() is not null;

    public static async Task<ArchiveListResult> ListAsync(string archivePath, CancellationToken ct)
    {
        var exe = Resolve7zPath();
        if (exe is null)
        {
            return new ArchiveListResult { Ok = false, Error = "未找到内嵌的 7z.exe（应位于程序目录 Assets 下）" };
        }

        var (code, stdout, stderr) = await RunAsync(exe, $"l -slt -y -sccUTF-8 -- \"{archivePath}\"", ct).ConfigureAwait(false);
        if (code != 0 && string.IsNullOrWhiteSpace(stdout))
        {
            return new ArchiveListResult { Ok = false, Error = TrimErr(stderr) };
        }

        var entries = new List<ArchiveEntry>();
        var totalBytes = 0L;
        var encrypted = false;

        string? curPath = null;
        long curSize = 0;
        var curDir = true;
        var curEncrypted = false;

        void Flush()
        {
            if (curPath is null)
            {
                return;
            }

            if (!curDir)
            {
                entries.Add(new ArchiveEntry { Path = curPath, Size = curSize, Encrypted = curEncrypted });
                totalBytes += Math.Max(0, curSize);
                if (curEncrypted)
                {
                    encrypted = true;
                }
            }

            curPath = null;
            curSize = 0;
            curDir = true;
            curEncrypted = false;
        }

        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Length == 0)
            {
                Flush();
                continue;
            }

            if (line.StartsWith("Path = ", StringComparison.Ordinal))
            {
                Flush();
                curPath = line[7..].Trim();
            }
            else if (line.StartsWith("Size = ", StringComparison.Ordinal))
            {
                long.TryParse(line[7..].Trim(), out curSize);
            }
            else if (line.StartsWith("Folder = ", StringComparison.Ordinal))
            {
                curDir = line[9..].Trim() == "+";
            }
            else if (line.StartsWith("Encrypted = ", StringComparison.Ordinal))
            {
                curEncrypted = line[12..].Trim() == "+";
            }
        }

        Flush();

        if (entries.Count == 0 && code != 0)
        {
            return new ArchiveListResult { Ok = false, Error = TrimErr(stderr) };
        }

        return new ArchiveListResult
        {
            Ok = true,
            Entries = entries,
            TotalBytes = totalBytes,
            HasEncryptedEntries = encrypted
        };
    }

    /// <summary>解包到临时目录，返回解包目录与是否成功。</summary>
    public static async Task<(bool Ok, string DestDir, string Error)> ExtractAsync(
        string archivePath, string destDir, CancellationToken ct)
    {
        var exe = Resolve7zPath();
        if (exe is null)
        {
            return (false, destDir, "未找到内嵌的 7z.exe");
        }

        Directory.CreateDirectory(destDir);
        var (code, _, stderr) = await RunAsync(exe, $"x -y -o\"{destDir}\" -mmt=1 -bso0 -bsp0 -- \"{archivePath}\"", ct).ConfigureAwait(false);
        if (code != 0)
        {
            return (false, destDir, TrimErr(stderr));
        }

        return (true, destDir, string.Empty);
    }

    public static void SafeDelete(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch
        {
            // 临时目录清不掉不影响结果，系统会回收 %TEMP%
        }
    }

    private static string TrimErr(string stderr)
    {
        var text = (stderr ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            return "7z 返回非零退出码";
        }

        var lastLine = text.Split('\n').LastOrDefault(l => !string.IsNullOrWhiteSpace(l)) ?? text;
        return lastLine.Trim();
    }

    private static async Task<(int Code, string StdOut, string StdErr)> RunAsync(string exe, string args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exe,
            Arguments = args,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        using var proc = new Process { StartInfo = psi };
        try
        {
            proc.Start();
        }
        catch (Exception ex)
        {
            return (-1, string.Empty, ex.Message);
        }

        using var reg = ct.Register(() =>
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // ignore
            }
        });

        var outTask = proc.StandardOutput.ReadToEndAsync(ct);
        var errTask = proc.StandardError.ReadToEndAsync(ct);

        try
        {
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }

        var stdout = await outTask.ConfigureAwait(false);
        var stderr = await errTask.ConfigureAwait(false);
        return (proc.ExitCode, stdout, stderr);
    }
}