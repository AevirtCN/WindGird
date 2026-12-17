using Microsoft.Win32;
using WindGird.UI.Services.Browser;
using WindGird.UI.Services.Realtime;
using WindGird.UI.Services.Sharing;

namespace WindGird.UI.Services.Security;

public sealed class HealthItem
{
    public string Title { get; set; } = "";
    public bool Ok { get; set; }
    public int Weight { get; set; }
    public string Detail { get; set; } = "";
}

public sealed class HealthReport
{
    public int Score { get; set; }
    public List<HealthItem> Items { get; set; } = new();

    public string Grade => Score >= 90 ? "防护状态优秀" : Score >= 70 ? "防护基本到位" : "建议立即优化";

    public string ToText()
    {
        var lines = new List<string>();
        foreach (var item in Items)
        {
            lines.Add((item.Ok ? "✓ " : "! ") + item.Title + "：" + item.Detail);
        }
        lines.Add("");
        lines.Add($"当前评分 {Score} / 100 · {Grade}");
        return string.Join(Environment.NewLine, lines);
    }
}

/// <summary>V1.1.5 新增：一键系统安全体检（本地只读检查，不修改任何系统设置）。</summary>
public static class SystemHealthCheck
{
    public static HealthReport Evaluate()
    {
        var c = AppSettings.Current;
        var report = new HealthReport();
        var realtimeRunning = RealtimeGuard.Instance.IsRunning;
        var browserRunning = BrowserDownloadGuard.Instance.IsRunning;

        Add(report, "实时防护", 20, c.RealtimeProtection && realtimeRunning,
            c.RealtimeProtection
                ? (realtimeRunning ? $"正在监听 {RealtimeGuard.Instance.Roots.Count} 个热目录" : "已配置开启，但监听尚未启动")
                : "已在设置中关闭");

        Add(report, "浏览器下载预检", 15, c.BrowserDownloadGuardEnabled && browserRunning,
            c.BrowserDownloadGuardEnabled
                ? (browserRunning ? "64 线程预取到沙箱并提前阻断恶意下载" : "已配置开启，但监控未运行")
                : "已在设置中关闭");

        Add(report, "沙箱行为复核", 15, c.SandboxCheckEnabled,
            c.SandboxCheckEnabled ? "低完整性令牌 + Job Object 强绑定" : "已关闭，疑似样本不会进入沙箱复核");

        Add(report, "发布者签名信任", 10, c.TrustSignedPublisher,
            c.TrustSignedPublisher ? "仅放行微软签名与本项目钉死证书" : "已关闭，所有文件都走模型推理");

        var autoStart = StartupRegistration.IsEnabled();
        Add(report, "开机自启", 10, autoStart,
            autoStart ? "已注册当前用户启动项" : "未开启；重启后需要手动启动 WindGird");

        var uacEnabled = IsUacEnabled();
        Add(report, "用户账户控制 (UAC)", 10, uacEnabled,
            uacEnabled ? "已启用，危险操作需要确认" : "注册表显示 UAC 可能已关闭");

        var shareSafe = !c.SampleUploadConsent || c.AutoUploadSamples && AccountStore.Has(c.PreferredUploadProvider);
        Add(report, "样本共享授权", 10, shareSafe,
            !c.SampleUploadConsent
                ? "未开启上传，本机数据保持离线"
                : c.AutoUploadSamples
                    ? (AccountStore.Has(c.PreferredUploadProvider) ? "已同意上传并绑定账户，自动上传已启用" : "已同意上传但尚未绑定账户")
                    : "已同意手动上传");

        var historyCount = HistoryStore.Count;
        Add(report, "历史与隔离区", 10, true,
            $"历史 {historyCount} 条 · 隔离区 {QuarantineStore.Entries.Count} 个");

        report.Score = 0;
        var max = 0;
        foreach (var item in report.Items)
        {
            max += item.Weight;
            if (item.Ok) report.Score += item.Weight;
        }
        report.Score = max <= 0 ? 0 : (int)Math.Round(report.Score * 100.0 / max);
        return report;
    }

    private static void Add(HealthReport report, string title, int weight, bool ok, string detail)
    {
        report.Items.Add(new HealthItem { Title = title, Weight = weight, Ok = ok, Detail = detail });
    }

    private static bool IsUacEnabled()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            var value = key?.GetValue("EnableLUA");
            return value is int v ? v != 0 : true;
        }
        catch
        {
            return true;
        }
    }
}