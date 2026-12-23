using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using WindGird.UI.Models;
using WindGird.UI.Services;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.Realtime;

namespace WindGird.UI.ViewModels;

public sealed partial class OverviewViewModel : ObservableObject
{
    public ObservableCollection<HistoryEntry> RecentHistory { get; } = [];

    [ObservableProperty]
    private string realtimeStatusText = "实时防护已关闭";

    [ObservableProperty]
    private string realtimeDetailText = "在设置中开启文件系统实时防护，文件落地即检测。";

    [ObservableProperty]
    private Brush realtimeBrush = VerdictPalette.Neutral;

    [ObservableProperty]
    private string modelText = "Availtr V3.2-Speedy";

    [ObservableProperty]
    private string strengthText = "推理强度：均衡";

    [ObservableProperty]
    private string thresholdText = "判定阈值 0.90";

    [ObservableProperty]
    private string deepChecksText = string.Empty;

    [ObservableProperty]
    private string quarantineCountText = "0";

    [ObservableProperty]
    private string trustCountText = "0";

    [ObservableProperty]
    private string historyCountText = "0";

    [ObservableProperty]
    private string threatCountText = "0";

    [ObservableProperty]
    private string lastScanText = "尚无扫描记录";

    [ObservableProperty]
    private string logStatusText = "实时推理日志：已开启";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RecentEmptyVisibility))]
    [NotifyPropertyChangedFor(nameof(RecentListVisibility))]
    private bool hasRecent;

    public Visibility RecentEmptyVisibility => HasRecent ? Visibility.Collapsed : Visibility.Visible;
    public Visibility RecentListVisibility => HasRecent ? Visibility.Visible : Visibility.Collapsed;

    public void Refresh()
    {
        var c = AppSettings.Current;

        var guard = RealtimeGuard.Instance;
        if (!c.RealtimeProtection)
        {
            RealtimeStatusText = "实时防护已关闭";
            RealtimeDetailText = "可在设置 → 安全与隔离中重新开启。";
            RealtimeBrush = VerdictPalette.Neutral;
        }
        else if (guard.IsRunning)
        {
            RealtimeStatusText = "实时防护运行中";
            RealtimeDetailText = $"正在监听 {guard.Roots.Count} 个热目录 · 已判定 {guard.ScannedCount} 个 · 已隔离 {guard.QuarantinedCount} 个";
            RealtimeBrush = VerdictPalette.Clean;
        }
        else
        {
            RealtimeStatusText = "实时防护未挂载";
            RealtimeDetailText = "已开启但未能挂上监听目录，请到设置页查看详情。";
            RealtimeBrush = VerdictPalette.Warning;
        }

        var model = ModelCatalog.Get(c.ModelId);
        var strength = ModelCatalog.GetStrength((InferenceStrength)Math.Clamp(c.InferenceStrength, 0, 2));
        ModelText = model.Name;
        StrengthText = $"推理强度：{strength.Name} · {strength.Tagline}";
        ThresholdText = $"判定阈值 {c.MaliciousThreshold:0.######}";

        var checks = new List<string>();
        checks.Add(c.ArchiveScanEnabled ? "压缩包解包 开" : "压缩包解包 关");
        checks.Add(c.OverlayScanEnabled ? "数据叠加 开" : "数据叠加 关");
        checks.Add(c.EntropyCheckEnabled ? "熵值检测 开" : "熵值检测 关");
        var effective = strength.AllowDepthChecks ? string.Empty : "（轻量强度下不执行）";
        DeepChecksText = string.Join(" · ", checks) + effective;

        try
        {
            QuarantineCountText = QuarantineStore.Entries.Count.ToString();
            TrustCountText = TrustStore.Entries.Count.ToString();
        }
        catch
        {
            QuarantineCountText = "—";
            TrustCountText = "—";
        }

        HistoryCountText = HistoryStore.Count.ToString();
        ThreatCountText = HistoryStore.MaliciousCount.ToString();

        RecentHistory.Clear();
        var entries = HistoryStore.All;
        foreach (var entry in entries.Take(7))
        {
            RecentHistory.Add(entry);
        }

        HasRecent = RecentHistory.Count > 0;
        if (entries.Count > 0)
        {
            var last = entries[0];
            LastScanText = $"最近一次：{last.FileName} · {last.VerdictText} · {last.TimeText}";
        }
        else
        {
            LastScanText = "尚无扫描记录";
        }

        LogStatusText = c.LiveLogEnabled ? "实时推理日志：已开启（扫描页右侧实况）" : "实时推理日志：已关闭";
    }
}