using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using WindGird.UI.Services.Engine;

namespace WindGird.UI.Models;

/// <summary>检测依据里的单行（模型分、熵值、签名、叠加数据等）。</summary>
public sealed class EvidenceItem
{
    public EvidenceItem(string label, string value, string detail)
    {
        Label = label;
        Value = value;
        Detail = detail;
    }

    public string Label { get; }
    public string Value { get; }
    public string Detail { get; }
    public Visibility DetailVisibility => string.IsNullOrWhiteSpace(Detail) ? Visibility.Collapsed : Visibility.Visible;
}

/// <summary>扫描结果列表里的一行（包装引擎的 ScanFinding，支持隔离/信任后的状态刷新）。</summary>
public sealed partial class FindingItem : ObservableObject
{
    public ScanFinding Source { get; }

    public FindingItem(ScanFinding source)
    {
        Source = source;
        isQuarantined = source.AutoQuarantined;
        Evidence = source.Evidence.Select(e => new EvidenceItem(e.Label, e.Value, e.Detail)).ToList();
    }

    public IReadOnlyList<EvidenceItem> Evidence { get; }
    public Visibility EvidenceVisibility => Evidence.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility FeedbackVisibility =>
        !string.IsNullOrEmpty(Source.Sha256) && Source.Verdict is "malicious" or "suspicious"
            ? Visibility.Visible
            : Visibility.Collapsed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VerdictText))]
    [NotifyPropertyChangedFor(nameof(VerdictBrush))]
    [NotifyPropertyChangedFor(nameof(Glyph))]
    [NotifyPropertyChangedFor(nameof(QuarantineVisibility))]
    [NotifyPropertyChangedFor(nameof(TrustVisibility))]
    [NotifyPropertyChangedFor(nameof(UploadVisibility))]
    private bool isQuarantined;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VerdictText))]
    [NotifyPropertyChangedFor(nameof(VerdictBrush))]
    [NotifyPropertyChangedFor(nameof(Glyph))]
    [NotifyPropertyChangedFor(nameof(QuarantineVisibility))]
    [NotifyPropertyChangedFor(nameof(TrustVisibility))]
    private bool isTrusted;

    public string FileName => Source.FileName;
    public string PathText => Source.DisplayPath;
    public string Note => Source.Note;
    public string Sha256 => Source.Sha256;
    public string SizeText => HistoryEntry.FormatSize(Source.SizeBytes);
    public string TimeText => Source.Time.ToString("HH:mm:ss");

    public string ScoreText
    {
        get
        {
            if (IsQuarantined) return "已加密移入隔离区";
            if (IsTrusted) return "已加入信任区";
            if (Source.SandboxVerdict == "malicious")
            {
                return $"沙箱确认 {Source.SandboxScore} 分 · 模型分 {Source.Score:0.0000}";
            }

            if (Source.SandboxVerdict == "suspicious")
            {
                return $"沙箱可疑 {Source.SandboxScore} 分";
            }

            if (Source.Verdict == "clean" && Source.SandboxVerdict == "clean")
            {
                return "沙箱未发现异常";
            }

            return Source.Verdict switch
            {
                "malicious" => $"恶意概率 {Source.Score:0.0000}",
                "suspicious" => string.IsNullOrEmpty(Source.ModelName) ? "启发式规则命中" : $"内嵌 PE 分数 {Source.Score:0.0000}",
                "trusted" => "发布者签名 / 信任区放行",
                "skipped" => "未完成分析",
                _ => $"恶意概率 {Source.Score:0.0000}"
            };
        }
    }

    public string VerdictText
    {
        get
        {
            if (IsQuarantined) return "已隔离";
            if (IsTrusted) return "已信任";
            return Source.Verdict switch
            {
                "malicious" => "恶意",
                "suspicious" => "可疑",
                "trusted" => "信任",
                "skipped" => "跳过",
                _ => "安全"
            };
        }
    }

    public Brush VerdictBrush
    {
        get
        {
            if (IsQuarantined) return VerdictPalette.Neutral;
            if (IsTrusted) return VerdictPalette.Clean;
            return Source.Verdict switch
            {
                "malicious" => VerdictPalette.Malicious,
                "suspicious" => VerdictPalette.Warning,
                "trusted" => VerdictPalette.Clean,
                "skipped" => VerdictPalette.Neutral,
                _ => VerdictPalette.Clean
            };
        }
    }

    public string Glyph
    {
        get
        {
            if (IsQuarantined) return "\uE72E";
            if (IsTrusted) return "\uE73E";
            return Source.Verdict switch
            {
                "malicious" => "\uE7BA",
                "suspicious" => "\uE7BA",
                "trusted" => "\uE73E",
                "skipped" => "\uE711",
                _ => "\uE73E"
            };
        }
    }

    public string TagsText => Source.Tags.Count > 0 ? string.Join("  ·  ", Source.Tags) : string.Empty;
    public Visibility SandboxVisibility =>
        Source.SandboxVerdict is "malicious" or "suspicious" or "clean" ? Visibility.Visible : Visibility.Collapsed;

    public string SandboxHeadline => Source.SandboxVerdict switch
    {
        "malicious" => $"确认恶意 · {Source.SandboxScore} 分",
        "suspicious" => $"发现可疑行为 · {Source.SandboxScore} 分",
        "clean" => Source.SandboxScore > 0 ? $"未达恶意 · {Source.SandboxScore} 分" : "未发现异常行为",
        _ => string.Empty
    };

    public Brush SandboxBrush => Source.SandboxVerdict switch
    {
        "malicious" => VerdictPalette.Malicious,
        "suspicious" => VerdictPalette.Warning,
        "clean" => VerdictPalette.Clean,
        _ => VerdictPalette.Neutral
    };

    public string SandboxDetail => Source.SandboxSummary;

    public Visibility TagsVisibility => Source.Tags.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility NoteVisibility => string.IsNullOrWhiteSpace(Source.Note) ? Visibility.Collapsed : Visibility.Visible;
    public Visibility HashVisibility => string.IsNullOrWhiteSpace(Source.Sha256) ? Visibility.Collapsed : Visibility.Visible;

    public bool CanQuarantineNow =>
        Source.Verdict == "malicious" && !Source.InArchive && !IsQuarantined && !IsTrusted && File.Exists(Source.Path);

    public Visibility QuarantineVisibility => CanQuarantineNow ? Visibility.Visible : Visibility.Collapsed;

    public Visibility TrustVisibility =>
        !IsTrusted && !IsQuarantined && !string.IsNullOrEmpty(Source.Sha256) &&
        (Source.Verdict is "malicious" or "suspicious")
            ? Visibility.Visible
            : Visibility.Collapsed;

    /// <summary>能否提交样本：恶意/可疑 + 有哈希 + 文件仍在原位置，或已经进了隔离区。</summary>
    public Visibility UploadVisibility =>
        !string.IsNullOrEmpty(Source.Sha256) &&
        Source.Verdict is "malicious" or "suspicious" &&
        (IsQuarantined || (!Source.InArchive && File.Exists(Source.Path)))
            ? Visibility.Visible
            : Visibility.Collapsed;
}

/// <summary>右侧实时推理日志的一行。</summary>
public sealed class LogItem
{
    public LogItem(InferenceLogEntry e)
    {
        TimeText = e.Time.ToString("HH:mm:ss");
        Kind = e.Kind;
        FileName = e.FileName;
        ScoreText = e.ScoreText;
        Detail = e.Detail;
        ElapsedText = e.ElapsedMs > 0 ? $"{e.ElapsedMs} ms" : string.Empty;
        IsDetailVisible = !string.IsNullOrWhiteSpace(e.Detail);
        HasScore = !string.IsNullOrWhiteSpace(e.ScoreText);

        VerdictBrush = e.Verdict switch
        {
            "malicious" => VerdictPalette.Malicious,
            "suspicious" => VerdictPalette.Warning,
            "trusted" => VerdictPalette.Clean,
            "clean" => VerdictPalette.Clean,
            _ => VerdictPalette.Neutral
        };
    }

    public string TimeText { get; }
    public string Kind { get; }
    public string FileName { get; }
    public string ScoreText { get; }
    public string Detail { get; }
    public string ElapsedText { get; }
    public Brush VerdictBrush { get; }
    public bool IsDetailVisible { get; }
    public bool HasScore { get; }
    public Visibility DetailVisibility => IsDetailVisible ? Visibility.Visible : Visibility.Collapsed;
    public Visibility ScoreVisibility => HasScore ? Visibility.Visible : Visibility.Collapsed;
    public Visibility ElapsedVisibility => string.IsNullOrEmpty(ElapsedText) ? Visibility.Collapsed : Visibility.Visible;
}

/// <summary>分区扫描里的一个磁盘选项。</summary>
public sealed partial class DriveItem : ObservableObject
{
    [ObservableProperty]
    private bool isChecked;

    public string Root { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public string SizeText { get; init; } = string.Empty;
    public string FreeText { get; init; } = string.Empty;
    public string Glyph { get; init; } = "\uEDA2";
}