using System.Runtime.InteropServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using WindGird.UI.Models;
using WindGird.UI.Services.Engine;

namespace WindGird.UI.Services;

/// <summary>
/// 误报反馈报告：只在本机生成 JSON，不自动上传；用户可以把报告贴到 Issue 或发给开发者。
/// 包含复现所需的哈希、模型、阈值、判定依据与沙箱结果，但不包含文件内容本身。
/// </summary>
public static class FalsePositiveReport
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public sealed class ReportFile
    {
        public string Path { get; set; } = string.Empty;
        public string Summary { get; set; } = string.Empty;
    }

    private sealed class EvidenceRecord
    {
        public string Label { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
        public string Detail { get; set; } = string.Empty;
    }

    private sealed class ReportPayload
    {
        public string Schema { get; set; } = "windgird-false-positive/1";
        public string GeneratedAt { get; set; } = string.Empty;
        public string AppVersion { get; set; } = string.Empty;
        public string ModelId { get; set; } = string.Empty;
        public string ModelName { get; set; } = string.Empty;
        public string InferenceStrength { get; set; } = string.Empty;
        public double ConfiguredThreshold { get; set; }
        public string FileName { get; set; } = string.Empty;
        public string DisplayPath { get; set; } = string.Empty;
        public string ContainerPath { get; set; } = string.Empty;
        public string Sha256 { get; set; } = string.Empty;
        public long SizeBytes { get; set; }
        public string Verdict { get; set; } = string.Empty;
        public double Score { get; set; }
        public double Threshold { get; set; }
        public string Model { get; set; } = string.Empty;
        public string Note { get; set; } = string.Empty;
        public List<string> Tags { get; set; } = [];
        public List<EvidenceRecord> Evidence { get; set; } = [];
        public string SandboxVerdict { get; set; } = string.Empty;
        public int SandboxScore { get; set; }
        public string SandboxSummary { get; set; } = string.Empty;
        public bool WasQuarantined { get; set; }
        public bool AutoQuarantined { get; set; }
        public string OsDescription { get; set; } = string.Empty;
    }

    public static ReportFile Write(ScanFinding finding, bool wasQuarantined)
    {
        var settings = AppSettings.Current;
        var dir = System.IO.Path.Combine(AppSettings.DataDirectory, "Feedback");
        Directory.CreateDirectory(dir);

        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        var shortHash = string.IsNullOrEmpty(finding.Sha256)
            ? "nohash"
            : finding.Sha256[..Math.Min(12, finding.Sha256.Length)];
        var path = System.IO.Path.Combine(dir, $"FalsePositive-{stamp}-{shortHash}.json");

        var payload = new ReportPayload
        {
            GeneratedAt = DateTimeOffset.Now.ToString("o"),
            AppVersion = UpdateService.CurrentVersionText,
            ModelId = settings.ModelId,
            ModelName = string.IsNullOrWhiteSpace(finding.ModelName) ? settings.ModelId : finding.ModelName,
            InferenceStrength = settings.InferenceStrength switch
            {
                0 => "轻量",
                2 => "深度",
                _ => "均衡"
            },
            ConfiguredThreshold = settings.MaliciousThreshold,
            FileName = finding.FileName,
            DisplayPath = finding.DisplayPath,
            ContainerPath = finding.ContainerPath,
            Sha256 = finding.Sha256,
            SizeBytes = finding.SizeBytes,
            Verdict = finding.Verdict,
            Score = finding.Score,
            Threshold = finding.Threshold,
            Model = finding.ModelName,
            Note = finding.Note,
            Tags = finding.Tags.ToList(),
            Evidence = finding.Evidence.Select(e => new EvidenceRecord
            {
                Label = e.Label,
                Value = e.Value,
                Detail = e.Detail
            }).ToList(),
            SandboxVerdict = finding.SandboxVerdict,
            SandboxScore = finding.SandboxScore,
            SandboxSummary = finding.SandboxSummary,
            WasQuarantined = wasQuarantined || finding.AutoQuarantined,
            AutoQuarantined = finding.AutoQuarantined,
            OsDescription = RuntimeInformation.OSDescription
        };

        var json = JsonSerializer.Serialize(payload, JsonOptions);
        File.WriteAllText(path, json, new UTF8Encoding(false));

        try
        {
            AuditLog.Write("feedback", "report", true,
                $"path={System.IO.Path.GetFileName(path)} sha={payload.Sha256} verdict={payload.Verdict} score={payload.Score:0.000000}");
        }
        catch
        {
            // 审计写失败不影响报告生成
        }

        return new ReportFile { Path = path, Summary = BuildSummary(finding, payload) };
    }

    private static string BuildSummary(ScanFinding f, ReportPayload p)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"WindGird Plus {p.AppVersion} 误报反馈");
        sb.AppendLine($"文件：{f.FileName}");
        sb.AppendLine($"路径：{f.DisplayPath}");
        if (string.IsNullOrEmpty(f.Sha256))
        {
            sb.AppendLine("SHA-256：（空）");
        }
        else
        {
            sb.AppendLine($"SHA-256：{f.Sha256}");
        }

        sb.AppendLine($"大小：{HistoryEntry.FormatSize(f.SizeBytes)}");
        sb.AppendLine($"判定：{f.Verdict} · {f.Score:0.000000}（阈值 {f.Threshold:0.000000}）");
        sb.AppendLine($"模型：{p.ModelName}（{p.ModelId}）· 推理强度 {p.InferenceStrength}");
        if (f.Tags.Count > 0)
        {
            sb.AppendLine("标签：" + string.Join(" / ", f.Tags));
        }

        foreach (var e in f.Evidence)
        {
            var detail = string.IsNullOrWhiteSpace(e.Detail) ? string.Empty : $"；{e.Detail}";
            sb.AppendLine($"- {e.Label}：{e.Value}{detail}");
        }

        if (f.Evidence.Count == 0 && !string.IsNullOrWhiteSpace(f.Note))
        {
            sb.AppendLine("说明：" + f.Note);
        }

        return sb.ToString().TrimEnd();
    }
}