using System.Text.Json.Serialization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace WindGird.UI.Models;

/// <summary>一次扫描的最终结论。字段与训练侧的 verdict/score/sha256 契约保持一致。</summary>
public sealed class ScanResult
{
    [JsonPropertyName("verdict")]
    public string Verdict { get; set; } = string.Empty;

    /// <summary>恶意概率（0.0 ~ 1.0），不是"安全置信度"。</summary>
    [JsonPropertyName("score")]
    public double Score { get; set; }

    [JsonPropertyName("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>本次判定使用的阈值（本地模型不再有远端引擎，阈值随结果一起带回便于展示）。</summary>
    [JsonIgnore]
    public double Threshold { get; set; } = 0.90;

    /// <summary>特征维度，正常情况下恒为 1537。</summary>
    [JsonIgnore]
    public int FeatureDim { get; set; } = 1537;

    public bool IsMalicious =>
        string.Equals(Verdict, "malicious", StringComparison.OrdinalIgnoreCase);
}

/// <summary>一条扫描记录。整体序列化进 history.json，所以 UI 派生属性一律 JsonIgnore。</summary>
public sealed class HistoryEntry
{
    public string FilePath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string Verdict { get; set; } = string.Empty;
    public double Score { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public DateTimeOffset ScannedAt { get; set; } = DateTimeOffset.Now;
    public long ElapsedMs { get; set; }

    [JsonIgnore]
    public bool IsMalicious => string.Equals(Verdict, "malicious", StringComparison.OrdinalIgnoreCase);

    /// <summary>由发布者签名信任放行，没有走过模型。</summary>
    [JsonIgnore]
    public bool IsTrusted => string.Equals(Verdict, "trusted", StringComparison.OrdinalIgnoreCase);

    [JsonIgnore]
    public string VerdictText => IsMalicious ? "恶意" : IsTrusted ? "信任" : "安全";

    /// <summary>与扫描页一致：恶意看恶意概率，安全看 1 - 恶意概率；签名放行没有分数。</summary>
    [JsonIgnore]
    public string ScoreText => IsTrusted
        ? "签名放行"
        : IsMalicious
            ? $"{Math.Clamp(Score, 0d, 1d) * 100d:0.0}%"
            : $"{(1d - Math.Clamp(Score, 0d, 1d)) * 100d:0.0}%";

    [JsonIgnore]
    public string TimeText => ScannedAt.LocalDateTime.ToString("MM-dd HH:mm:ss");

    [JsonIgnore]
    public string SizeText => FormatSize(SizeBytes);

    [JsonIgnore]
    public Brush VerdictBrush => IsMalicious ? VerdictPalette.Malicious : IsTrusted ? VerdictPalette.Neutral : VerdictPalette.Clean;

    public static string FormatSize(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB"];
        double size = bytes;
        var unit = 0;
        while (size >= 1024 && unit < units.Length - 1)
        {
            size /= 1024;
            unit++;
        }

        return unit == 0 ? $"{bytes} B" : $"{size:0.0} {units[unit]}";
    }
}

/// <summary>
/// 结论配色。深色底上 #C42B1C 发闷、浅色底上 #4ADE80 太淡，所以按主题分两套。
/// 主题在启动时确定，切换主题需重启（设置页已注明）。
/// </summary>
public static class VerdictPalette
{
    private static bool IsDark
    {
        get
        {
            var theme = Services.AppSettings.Current.Theme;
            if (theme == "Dark") return true;
            if (theme == "Light") return false;
            return Application.Current?.RequestedTheme == ApplicationTheme.Dark;
        }
    }

    public static SolidColorBrush Malicious { get; } = new(IsDark
        ? Color.FromArgb(255, 0xFF, 0x6B, 0x6B)
        : Color.FromArgb(255, 0xC4, 0x2B, 0x1C));

    public static SolidColorBrush Clean { get; } = new(IsDark
        ? Color.FromArgb(255, 0x4A, 0xDE, 0x80)
        : Color.FromArgb(255, 0x0F, 0x7B, 0x0F));

    public static SolidColorBrush Neutral { get; } = new(Color.FromArgb(255, 0x8A, 0x8A, 0x8A));

    /// <summary>可疑 / 需注意（既不是确认恶意，也不是安全）。</summary>
    public static SolidColorBrush Warning { get; } = new(IsDark
        ? Color.FromArgb(255, 0xF5, 0xB7, 0x4F)
        : Color.FromArgb(255, 0x9A, 0x67, 0x00));
}
