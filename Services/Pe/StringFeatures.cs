using System.Text;
using System.Text.RegularExpressions;
using WindGird.UI.Models;

namespace WindGird.UI.Services.Pe;

/// <summary>
/// 可打印字符串统计 + 关键词计数。
///
/// 这里的每个常量都必须和训练侧 training/extract_ember.py 严格一致，
/// 否则模型看到的是另一套特征分布，分数就不可信了：
///   ALLSTR = [\x20-\x7f]{5,}         （含 0x7F，长度至少 5）
///   STR_PATTERNS = 14 条正则，直接在原始字节上统计
/// </summary>
public static class StringFeatures
{
    /// <summary>训练侧 ALLSTR 要求的最短长度。</summary>
    private const int MinLength = 5;

    /// <summary>训练侧可打印区间是 0x20..0x7F（含 DEL）。</summary>
    private const byte PrintableMin = 0x20;
    private const byte PrintableMax = 0x7F;

    /// <summary>
    /// 与 extract_ember.STR_PATTERNS 一一对应（模式原文照抄，包括 path 里那个双反斜杠）。
    /// </summary>
    private static readonly (string Name, Regex Pattern)[] KeywordPatterns =
    [
        ("url", Make(@"https?://", true)),
        ("path", Make(@"[a-z]:\\\\", true)),
        ("registry", Make(@"HKEY_", false)),
        ("mz", Make(@"MZ", false)),
        ("dll", Make(@"\.dll", true)),
        ("exe", Make(@"\.exe", true)),
        ("cmd", Make(@"cmd\.exe", true)),
        ("powershell", Make(@"powershell", true)),
        ("temp", Make(@"%temp%|\\temp\\", true)),
        ("appdata", Make(@"appdata", true)),
        ("base64", Make(@"base64", true)),
        ("socket", Make(@"WSAStartup|socket|connect", true)),
        ("crypto", Make(@"CryptEncrypt|CryptDecrypt|Rijndael|AES", true)),
        ("inject", Make(@"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread", true))
    ];

    private static Regex Make(string pattern, bool ignoreCase) => new(
        pattern,
        RegexOptions.Compiled | RegexOptions.CultureInvariant |
        (ignoreCase ? RegexOptions.IgnoreCase : RegexOptions.None),
        TimeSpan.FromSeconds(10));

    public static StringsInfo Extract(byte[] data)
    {
        var info = new StringsInfo();
        var dist = new int[96];
        var lengths = new List<int>(4096);

        var runStart = -1;
        for (var i = 0; i <= data.Length; i++)
        {
            var printable = i < data.Length && data[i] >= PrintableMin && data[i] <= PrintableMax;

            if (printable)
            {
                if (runStart < 0)
                {
                    runStart = i;
                }

                continue;
            }

            if (runStart >= 0)
            {
                var len = i - runStart;
                if (len >= MinLength)
                {
                    lengths.Add(len);
                    for (var k = runStart; k < i; k++)
                    {
                        dist[data[k] - PrintableMin]++;
                    }
                }

                runStart = -1;
            }
        }

        info.NumStrings = lengths.Count;
        info.AvLength = lengths.Count > 0 ? lengths.Average() : 0;
        info.PrintableDist = dist;
        info.Printables = dist.Sum();
        info.Entropy = EntropyOfDistribution(dist);
        info.StringCounts = CountKeywords(data);

        return info;
    }

    private static double EntropyOfDistribution(int[] dist)
    {
        var total = 0L;
        foreach (var c in dist)
        {
            total += c;
        }

        if (total == 0)
        {
            return 0;
        }

        var h = 0.0;
        foreach (var c in dist)
        {
            if (c == 0)
            {
                continue;
            }

            var p = c / (double)total;
            h -= p * Math.Log2(p);
        }

        return h;
    }

    /// <summary>
    /// 在原始文件字节上跑 14 条正则，统计出现次数。
    /// 用 Latin1 做 1:1 字节映射，等价于 Python 在 bytes 上 findall。
    /// </summary>
    private static Dictionary<string, int> CountKeywords(byte[] data)
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        if (data.Length == 0)
        {
            return counts;
        }

        var text = Encoding.Latin1.GetString(data);

        foreach (var (name, pattern) in KeywordPatterns)
        {
            var n = pattern.Matches(text).Count;
            if (n > 0)
            {
                counts[name] = n;
            }
        }

        return counts;
    }
}