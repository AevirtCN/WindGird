using System.Net;
using System.Text.RegularExpressions;
using WindGird.UI.Services;

namespace WindGird.UI.Services.Browser;

/// <summary>
/// V1.5.0 OneSync 网页防护：对浏览器主框架导航与下载链接做快速启发式判定。
/// 只做本地规则判断（不把访问网址发到远端），命中高置信度钓鱼/恶意下载特征时由 Edge 扩展拦截到本地提示页。
/// </summary>
public static class WebUrlGuard
{
    private static readonly HashSet<string> RiskyTlds = new(StringComparer.OrdinalIgnoreCase)
    { "tk", "ml", "ga", "cf", "gq", "top", "click", "download", "zip", "mov" };

    private static readonly HashSet<string> RiskyExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".msi", ".msp", ".scr", ".com", ".pif", ".cpl", ".bat", ".cmd", ".ps1",
        ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar", ".lnk", ".reg",
        ".iso", ".img", ".docm", ".xlsm", ".pptm"
    };

    private static readonly string[] PhishingWords =
    {
        "login", "signin", "verify", "account", "password", "secure", "update", "wallet", "recover", "unlock"
    };

    private static readonly string[] BrandWords =
    {
        "microsoft", "office", "outlook", "paypal", "apple", "icloud", "steam", "tencent", "wechat", "alipay", "taobao", "qq"
    };

    private static readonly HashSet<string> OfficialRoots = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft.com", "live.com", "office.com", "outlook.com", "paypal.com", "apple.com", "icloud.com",
        "steampowered.com", "steamcommunity.com", "tencent.com", "qq.com", "weixin.qq.com", "alipay.com", "taobao.com"
    };

    private static string BlockListFile => Path.Combine(AppSettings.DataDirectory, "web-blocklist.txt");
    private static readonly Lazy<HashSet<string>> BlockedHosts = new(LoadBlockedHosts);

    public sealed class UrlVerdict
    {
        public string Verdict { get; init; } = "clean";
        public int Score { get; init; }
        public string Reason { get; init; } = "ok";
        public string Host { get; init; } = string.Empty;
        public bool IsMalicious => Verdict == "malicious";
    }

    public static UrlVerdict Analyze(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return new UrlVerdict { Reason = "unsupported-url" };
        }
        if (!AppSettings.Current.WebProtectionEnabled)
        {
            return new UrlVerdict { Reason = "web-guard-disabled", Host = uri.Host };
        }

        var host = uri.Host.TrimEnd('.').ToLowerInvariant();
        if (BlockedHosts.Value.Contains(host) || BrowserDownloadGuard.Instance.IsBlocked(url))
        {
            return new UrlVerdict { Verdict = "malicious", Score = 1.0, Reason = "blocklist", Host = host };
        }

        var reasons = new List<string>();
        var score = 0;
        var path = Uri.UnescapeDataString(uri.AbsolutePath).ToLowerInvariant();
        var ext = Path.GetExtension(path);

        var isIp = IPAddress.TryParse(host, out var ip);
        if (host.StartsWith("xn--", StringComparison.Ordinal) || host.Contains(".xn--", StringComparison.Ordinal))
        {
            score += 35;
            reasons.Add("Punycode 国际化域名（可能仿冒）");
        }
        if (isIp && uri.Scheme == Uri.UriSchemeHttp)
        {
            score += 25;
            reasons.Add("未加密 HTTP 直接访问 IP 地址");
        }
        var tld = host.Contains('.') ? host[(host.LastIndexOf('.') + 1)..] : string.Empty;
        if (RiskyTlds.Contains(tld) && RiskyExtensions.Contains(ext))
        {
            score += 25;
            reasons.Add($"高风险域名后缀 .{tld} 提供可执行下载");
        }
        if (RiskyExtensions.Contains(ext))
        {
            score += uri.Scheme == Uri.UriSchemeHttp ? 40 : 22;
            reasons.Add("链接直接指向可执行/脚本类文件");
            if (isIp) score += 15;
        }
        if (uri.Scheme == Uri.UriSchemeHttp && (PhishingWords.Any(w => path.Contains(w)) || PhishingWords.Any(w => host.Contains(w))))
        {
            score += 10;
        }
        if (uri.Scheme == Uri.UriSchemeHttp && BrandWords.Any(b => host.Contains(b)))
        {
            score += 20;
            reasons.Add("未加密 HTTP 仿冒品牌登录页");
        }
        if (BrandWords.Any(b => host.Contains(b) || host.Contains(b + "-")) && !IsOfficialHost(host))
        {
            var hyphen = host.Count(c => c == '-') >= 2;
            if (hyphen || host.Contains("login") || host.Contains("verify") || host.Contains("secure"))
            {
                score += 35;
                reasons.Add("非官方域名仿冒品牌登录/验证页面");
            }
        }
        if (host.Length > 60 || host.Count(c => c == '.') > 5)
        {
            score += 10;
        }

        // 短链接在下载可执行文件时直接提示可疑（不直接拦截，避免误伤正常网盘）。
        if (RiskyExtensions.Contains(ext) && uri.Scheme == Uri.UriSchemeHttp)
        {
            score += 8;
        }

        var verdict = score >= 55 ? "malicious" : score >= 30 ? "suspicious" : "clean";
        return new UrlVerdict
        {
            Verdict = verdict,
            Score = Math.Clamp(score, 0, 100),
            Reason = reasons.Count > 0 ? string.Join("；", reasons) : "ok",
            Host = host
        };
    }

    private static bool IsOfficialHost(string host)
    {
        foreach (var root in OfficialRoots)
        {
            if (host.Equals(root, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + root, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static void BlockHost(string host)
    {
        host = host.Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253) return;
        if (!BlockedHosts.IsValueCreated) _ = BlockedHosts.Value;
        if (!BlockedHosts.Value.Add(host)) return;
        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            File.AppendAllText(BlockListFile, host + Environment.NewLine);
        }
        catch { }
    }

    private static HashSet<string> LoadBlockedHosts()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (File.Exists(BlockListFile))
            {
                foreach (var line in File.ReadAllLines(BlockListFile))
                {
                    var h = line.Trim().ToLowerInvariant();
                    if (h.Length > 0 && !h.StartsWith('#')) set.Add(h);
                }
            }
        }
        catch { }
        return set;
    }
}
