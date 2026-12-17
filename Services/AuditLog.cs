using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WindGird.UI.Services;

/// <summary>
/// 审计日志：JSONL，每条记录带前一条的哈希（哈希链）。
/// 目的不是防篡改到无法伪造，而是让"悄悄删掉中间几条"这类操作留下断链痕迹。
/// </summary>
public static class AuditLog
{
    private static readonly object Gate = new();
    private static string _lastHash = new string('0', 64);
    private static bool _chainLoaded;

    private static string FilePath => Path.Combine(AppSettings.DataDirectory, "audit.log");

    /// <summary>
    /// 接着上一条往下写，而不是每次启动都把 prev 归零。
    /// 之前 _lastHash 只活在进程里：程序每重启一次，链就从全 0 重新起头，
    /// 于是"删掉上次运行的最后几条"根本看不出断链——那样哈希链等于白写。
    /// </summary>
    private static void LoadChainTail()
    {
        if (_chainLoaded)
        {
            return;
        }

        _chainLoaded = true;
        try
        {
            if (!File.Exists(FilePath))
            {
                return;
            }

            string? last = null;
            foreach (var line in File.ReadLines(FilePath))
            {
                if (!string.IsNullOrWhiteSpace(line))
                {
                    last = line;
                }
            }

            if (last is null)
            {
                return;
            }

            using var doc = JsonDocument.Parse(last);
            if (doc.RootElement.TryGetProperty("hash", out var hash) && hash.GetString() is { Length: 64 } value)
            {
                _lastHash = value;
            }
        }
        catch
        {
            // 最后一行写坏了：保持全 0 起头，下一条会留下可见的断链，反而是对的
        }
    }

    public static void Write(string area, string action, bool ok, string detail)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(AppSettings.DataDirectory);
                LoadChainTail();

                var record = new
                {
                    t = DateTimeOffset.Now.ToString("O"),
                    area,
                    action,
                    ok,
                    detail,
                    prev = _lastHash
                };

                var json = JsonSerializer.Serialize(record);
                var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_lastHash + json))).ToLowerInvariant();
                record = null;

                var line = $"{{\"t\":\"{DateTimeOffset.Now:O}\",\"area\":\"{Escape(area)}\",\"action\":\"{Escape(action)}\",\"ok\":{ok.ToString().ToLowerInvariant()},\"detail\":\"{Escape(detail)}\",\"prev\":\"{_lastHash}\",\"hash\":\"{hash}\"}}";
                File.AppendAllText(FilePath, line + Environment.NewLine, new UTF8Encoding(false));
                _lastHash = hash;
            }
        }
        catch
        {
            // 审计写失败不能影响主流程
        }
    }

    private static string Escape(string? s) => (s ?? string.Empty)
        .Replace("\\", "\\\\", StringComparison.Ordinal)
        .Replace("\"", "\\\"", StringComparison.Ordinal)
        .Replace("\r", " ", StringComparison.Ordinal)
        .Replace("\n", " ", StringComparison.Ordinal);

    /// <summary>
    /// 校验哈希链的接续关系：第 N 条的 prev 必须等于第 N-1 条的 hash。
    /// 能抓出"中间删掉几条 / 调换顺序"，抓不出"整份重造后再重算"——那种要靠外部留痕，这里不吹牛。
    /// </summary>
    public static (bool Ok, int Lines, int BrokenLine, string Detail) VerifyLinks()
    {
        try
        {
            if (!File.Exists(FilePath))
            {
                return (true, 0, 0, "还没有审计记录。");
            }

            var lines = File.ReadAllLines(FilePath).Where(l => !string.IsNullOrWhiteSpace(l)).ToList();
            if (lines.Count == 0)
            {
                return (true, 0, 0, "还没有审计记录。");
            }

            string? prevHash = null;
            for (var i = 0; i < lines.Count; i++)
            {
                using var doc = JsonDocument.Parse(lines[i]);
                var root = doc.RootElement;

                if (prevHash is not null)
                {
                    var prev = root.TryGetProperty("prev", out var p) ? p.GetString() : null;
                    if (!string.Equals(prev, prevHash, StringComparison.OrdinalIgnoreCase))
                    {
                        return (false, lines.Count, i + 1, $"第 {i + 1} 行的 prev 与上一行的 hash 不衔接，中间可能被删改过。");
                    }
                }

                prevHash = root.TryGetProperty("hash", out var h) ? h.GetString() : null;
                if (prevHash is null)
                {
                    return (false, lines.Count, i + 1, $"第 {i + 1} 行没有 hash 字段。");
                }
            }

            return (true, lines.Count, 0, $"共 {lines.Count} 条记录，链完整。");
        }
        catch (Exception ex)
        {
            return (false, 0, 0, "校验失败：" + ex.Message);
        }
    }

    /// <summary>最近 N 条（供设置页展示）。</summary>
    public static IReadOnlyList<string> Tail(int count)
    {
        try
        {
            if (!File.Exists(FilePath))
            {
                return [];
            }

            var lines = File.ReadAllLines(FilePath);
            return lines.Skip(Math.Max(0, lines.Length - count)).ToList();
        }
        catch
        {
            return [];
        }
    }
}