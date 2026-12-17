using System.Text.Json.Serialization;

namespace WindGird.UI.Models;

/// <summary>隔离区条目。落盘时整表加密，这里只是内存视图。</summary>
public sealed class QuarantineEntry
{
    public string Id { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string OriginalPath { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public double Score { get; set; }
    public DateTimeOffset QuarantinedAt { get; set; } = DateTimeOffset.Now;
    public string Note { get; set; } = string.Empty;

    [JsonIgnore]
    public bool StillExists => !string.IsNullOrEmpty(OriginalPath) && System.IO.File.Exists(OriginalPath);

    [JsonIgnore]
    public string SizeText => HistoryEntry.FormatSize(SizeBytes);

    [JsonIgnore]
    public string TimeText => QuarantinedAt.LocalDateTime.ToString("yyyy-MM-dd HH:mm");

    [JsonIgnore]
    public string ScoreText => $"{Math.Clamp(Score, 0d, 1d) * 100d:0.0}%";

    [JsonIgnore]
    public string SubText => $"{TimeText}　·　{SizeText}　·　恶意概率 {ScoreText}";

    [JsonIgnore]
    public string RestoredBadge => StillExists ? "原位置已有同名文件" : string.Empty;
}

/// <summary>信任区条目：按 SHA-256 命中（换路径也认），也接受完全相同的路径。</summary>
public sealed class TrustEntry
{
    public string Sha256 { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public double Score { get; set; }
    public DateTimeOffset AddedAt { get; set; } = DateTimeOffset.Now;
    public string Note { get; set; } = string.Empty;

    [JsonIgnore]
    public string TimeText => AddedAt.LocalDateTime.ToString("yyyy-MM-dd HH:mm");

    [JsonIgnore]
    public string SubText => $"{TimeText}　·　恶意概率 {Math.Clamp(Score, 0d, 1d) * 100d:0.0}%";

    [JsonIgnore]
    public string ShortHash => Sha256.Length >= 16 ? Sha256[..16] + "…" : Sha256;

    public bool Matches(string sha256, string path) =>
        (!string.IsNullOrEmpty(Sha256) && string.Equals(Sha256, sha256, StringComparison.OrdinalIgnoreCase))
        || (!string.IsNullOrEmpty(Path) && string.Equals(Path, path, StringComparison.OrdinalIgnoreCase));
}