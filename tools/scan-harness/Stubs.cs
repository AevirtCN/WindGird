// 扫描引擎离线冒烟测试用的最小桩：不触碰真实历史库 / 信任区。
using System.Text.Json.Serialization;

namespace WindGird.UI.Models
{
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

        [JsonIgnore] public bool IsMalicious => Verdict == "malicious";
        [JsonIgnore] public bool IsTrusted => Verdict == "trusted";
        [JsonIgnore] public string VerdictText => IsMalicious ? "恶意" : IsTrusted ? "信任" : "安全";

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
}

namespace WindGird.UI.Services
{
    public static class HistoryStore
    {
        public static readonly List<WindGird.UI.Models.HistoryEntry> Added = [];

        public static void Add(WindGird.UI.Models.HistoryEntry entry)
        {
            lock (Added)
            {
                Added.Add(entry);
            }
        }
    }

    public static class TrustStore
    {
        public static bool HasAny => false;

        public static bool IsTrusted(string sha256, string path) => false;
    }

    public static class QuarantineStore
    {
        public static readonly List<WindGird.UI.Models.QuarantineEntry> Entries = [];

        public static WindGird.UI.Models.QuarantineEntry Quarantine(string path, double score, string note = "")
        {
            var entry = new WindGird.UI.Models.QuarantineEntry
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                FileName = Path.GetFileName(path),
                OriginalPath = path,
                Score = score,
                Note = note
            };
            lock (Entries)
            {
                Entries.Add(entry);
            }

            return entry;
        }
    }
}
namespace WindGird.UI.Models
{
    public sealed class QuarantineEntry
    {
        public string Id { get; set; } = string.Empty;
        public string FileName { get; set; } = string.Empty;
        public string OriginalPath { get; set; } = string.Empty;
        public double Score { get; set; }
        public string Note { get; set; } = string.Empty;
    }
}