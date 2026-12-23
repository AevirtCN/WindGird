using System.Text;
using System.Text.RegularExpressions;
using WindGird.UI.Models;

namespace WindGird.UI.Services.Pe;

/// <summary>
/// 可打印字符串统计 + 关键词计数。
///
/// 口径对齐 EMBER2024 官方特征提取器（FutureComputing4AI/ember2024 · thrember.features.StringExtractor）：
///   ALLSTR = [\x20-\x7f]{5,}
///   STR_PATTERNS = 官方 77 条 IOC / Windows / 网络 / 加密 / 杂项关键词正则，键名与训练集
///   strings.string_counts 完全一致（features.py 会对键名做 crc32 哈希分桶，键名错一位特征就错位）。
/// </summary>
public static class StringFeatures
{
    /// <summary>官方 ALLSTR 要求的最短长度。</summary>
    private const int MinLength = 5;

    /// <summary>可打印区间 0x20..0x7F（含 DEL）。</summary>
    private const byte PrintableMin = 0x20;
    private const byte PrintableMax = 0x7F;

    /// <summary>EMBER2024 官方 StringExtractor._regexes（逐条照抄，保留官方命名/大小写敏感设置）。</summary>
    private static readonly (string Name, Regex Pattern)[] KeywordPatterns =
    [
        ("url", Make(@"\b(?:http|https|ftp):\/\/[a-zA-Z0-9-._~:?#[\]@!$&'()*+,;=]+", false)),
        ("ipv4_addr", Make(@"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b", false)),
        ("ipv6_addr", Make(@"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b", false)),
        ("mac_addr", Make(@"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b", false)),
        ("email_addr", Make(@"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b", false)),
        ("btc_wallet", Make(@"[13][a-km-zA-HJ-NP-Z1-9]{25,34}", false)),
        ("file_path", Make(@"\bC:/", false)),
        ("dos_msg", Make(@"!This program ", false)),
        ("registry_key", Make(@"\b(?:KHEY_|KHLM|HKCU)", false)),
        ("/dev/", Make(@"/dev/", false)),
        ("/proc/", Make(@"/proc/", false)),
        ("/bin/", Make(@"/bin/", false)),
        ("/usr/", Make(@"/usr/", false)),
        ("/tmp/", Make(@"/tmp/", false)),
        ("/URI", Make(@"/URI", false)),
        ("/FlateDecode", Make(@"/FlateDecode", false)),
        ("/EmbeddedFile", Make(@"/EmbeddedFile", false)),
        ("html", Make(@"html", true)),
        ("javascript", Make(@"javascript", true)),
        ("<script", Make(@"<script", true)),
        (".click(", Make(@".click", true)),
        ("onlick", Make(@"onclick", true)),
        ("powershell", Make(@"powershell", true)),
        ("Invoke-Expression", Make(@"Invoke-Expression", false)),
        ("Invoke-Command", Make(@"Invoke-Command", false)),
        ("Start-process", Make(@"Start-process", false)),
        ("get", Make(@"GET /", true)),
        ("post", Make(@"POST /", true)),
        ("http", Make(@"HTTP/", true)),
        ("http://", Make(@"http://", true)),
        ("https://", Make(@"https://", true)),
        ("ftp", Make(@"ftp:", true)),
        ("useragent", Make(@"User-Agent", true)),
        ("cookie", Make(@"cookie", true)),
        ("internet", Make(@"internet", true)),
        ("download", Make(@"download", true)),
        ("connect", Make(@"connect", true)),
        ("base64", Make(@"base64", true)),
        ("base64string", Make(@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", false)),
        ("crypt", Make(@"crypt", false)),
        ("encode", Make(@"encode", true)),
        ("decode", Make(@"decode", true)),
        ("cache", Make(@"cache", true)),
        ("certificate", Make(@"certificate", true)),
        ("clipboard", Make(@"clipboard", true)),
        ("command", Make(@"command", true)),
        ("create", Make(@"create", true)),
        ("debug", Make(@"debug", true)),
        ("delete", Make(@"delete", true)),
        ("desktop", Make(@"desktop", true)),
        ("directory", Make(@"directory", true)),
        ("disk", Make(@"disk", true)),
        ("environment", Make(@"environment", true)),
        ("enum", Make(@"enum", true)),
        ("exit", Make(@"exit", true)),
        ("file", Make(@"file", true)),
        ("hostname", Make(@"hostname", true)),
        ("install", Make(@"install", true)),
        ("hidden", Make(@"hidden", true)),
        ("keyboard", Make(@"keyboard", true)),
        ("memory", Make(@"memory", true)),
        ("module", Make(@"module", true)),
        ("mutex", Make(@"mutex", true)),
        ("password", Make(@"password", true)),
        ("privilege", Make(@"privilege", true)),
        ("process", Make(@"process", true)),
        ("remote", Make(@"remote", true)),
        ("resource", Make(@"resource", true)),
        ("security", Make(@"security", true)),
        ("service", Make(@"service", true)),
        ("shell", Make(@"shell", true)),
        ("snapshot", Make(@"snapshot", true)),
        ("system", Make(@"system", true)),
        ("thread", Make(@"thread", true)),
        ("token", Make(@"token", true)),
        ("wallet", Make(@"wallet", true)),
        ("window", Make(@"window", true)),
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
    /// 在原始文件字节上跑官方 77 条正则，统计出现次数（0 次的键不写，和官方 string_counts 一致）。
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
