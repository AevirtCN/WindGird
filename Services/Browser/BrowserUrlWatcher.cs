using System.Text;
using System.Text.RegularExpressions;

namespace WindGird.UI.Services.Browser;

/// <summary>
/// 从 Edge / Chrome / Firefox 的本机浏览记录数据库中嗅探最近出现的下载链接。
/// 只读文件尾部且以只读共享方式拷贝，不修改浏览器数据库；只关注可执行/压缩包/文档等高风险扩展名。
/// </summary>
public sealed class BrowserUrlWatcher
{
    private static readonly Regex UrlRegex = new(@"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", RegexOptions.Compiled);
    private static readonly HashSet<string> RiskExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".msi", ".msp", ".dll", ".scr", ".com", ".pif", ".cpl", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar", ".lnk", ".reg", ".iso", ".img", ".apk", ".zip", ".rar",
        ".7z", ".tar", ".gz", ".tgz", ".cab", ".docm", ".xlsm", ".pptm", ".pdf"
    };

    private readonly Dictionary<string, DateTime> _seen = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _recent = new();
    private bool _seeded;

    /// <summary>最近几轮嗅探到的下载链接（用于把浏览器临时文件与 URL 关联）。</summary>
    public IReadOnlyList<string> RecentUrls => _recent;

    public IReadOnlyList<string> Poll()
    {
        var found = new List<string>();
        foreach (var file in EnumerateBrowserDatabases())
        {
            foreach (var url in ReadUrls(file))
            {
                var clean = Clean(url);
                if (!LooksInteresting(clean)) continue;
                if (_seen.ContainsKey(clean)) continue;
                _seen[clean] = DateTime.UtcNow;
                if (_seeded) found.Add(clean);
            }
        }

        // 首次轮询只把浏览器里已有的历史链接记为基线，不预取旧下载，避免启动时惊群。
        if (!_seeded)
        {
            _seeded = true;
            return found;
        }

        _recent.AddRange(found);
        if (_recent.Count > 48) _recent.RemoveRange(0, _recent.Count - 48);

        // 控制内存
        if (_seen.Count > 4000)
        {
            var cutoff = _seen.Values.OrderByDescending(t => t).Take(1500).Min();
            foreach (var key in _seen.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToList())
                _seen.Remove(key);
        }
        return found;
    }

    private static IEnumerable<string> EnumerateBrowserDatabases()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var candidates = new List<string>
        {
            Path.Combine(local, "Microsoft", "Edge", "User Data", "Default", "History"),
            Path.Combine(local, "Google", "Chrome", "User Data", "Default", "History"),
            Path.Combine(local, "Google", "Chrome Beta", "User Data", "Default", "History"),
            Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "History")
        };
        try
        {
            var ff = Path.Combine(roaming, "Mozilla", "Firefox", "Profiles");
            if (Directory.Exists(ff))
            {
                foreach (var dir in Directory.EnumerateDirectories(ff))
                {
                    candidates.Add(Path.Combine(dir, "places.sqlite"));
                    candidates.Add(Path.Combine(dir, "downloads.sqlite"));
                }
            }
        }
        catch { }
        return candidates.Where(File.Exists);
    }

    private static IEnumerable<string> ReadUrls(string path)
    {
        var found = new List<string>();
        try
        {
            byte[] buffer;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var take = (int)Math.Min(fs.Length, 6L * 1024 * 1024);
                if (take <= 0) return found;
                fs.Seek(-take, SeekOrigin.End);
                buffer = new byte[take];
                var total = 0;
                while (total < take)
                {
                    var n = fs.Read(buffer, total, take - total);
                    if (n <= 0) break;
                    total += n;
                }
                if (total < take) Array.Resize(ref buffer, total);
            }

            var ascii = Encoding.ASCII.GetString(buffer);
            var utf16 = Encoding.Unicode.GetString(buffer);
            foreach (var text in new[] { ascii, utf16 })
            {
                foreach (Match m in UrlRegex.Matches(text))
                {
                    if (m.Length <= 2048) found.Add(m.Value);
                }
            }
        }
        catch
        {
            // 浏览器正在写入时偶发读失败，下一轮再试
        }
        return found;
    }

    private static string Clean(string url)
    {
        return url.TrimEnd('.', ',', ')', ';', '"', '\'', ']', '>');
    }

    private static bool LooksInteresting(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        var ext = Path.GetExtension(uri.AbsolutePath);
        if (RiskExtensions.Contains(ext)) return true;
        return url.Contains("/download", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(ext);
    }
}