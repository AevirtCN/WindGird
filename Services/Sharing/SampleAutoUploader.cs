using WindGird.UI.Models;
using WindGird.UI.Services.Engine;

namespace WindGird.UI.Services.Sharing;

/// <summary>扫描发现恶意样本且用户勾选“自动上传”时，静默走 fork → 分支 → 提交 → PR。</summary>
public static class SampleAutoUploader
{
    public static async Task TryAutoUploadAsync(ScanFinding finding)
    {
        try
        {
            var s = AppSettings.Current;
            if (!s.SampleUploadConsent || !s.AutoUploadSamples)
            {
                return;
            }

            if (finding.Verdict != "malicious" || string.IsNullOrWhiteSpace(finding.Sha256))
            {
                return;
            }

            var provider = s.PreferredUploadProvider;
            if (!AccountStore.Has(provider))
            {
                provider = string.Equals(provider, OAuthService.Gitee, StringComparison.OrdinalIgnoreCase)
                    ? OAuthService.GitHub
                    : OAuthService.Gitee;
                if (!AccountStore.Has(provider))
                {
                    return;
                }
            }

            byte[] data;
            string fileName;
            if (finding.AutoQuarantined || !File.Exists(finding.Path))
            {
                var entry = QuarantineStore.FindBySha256(finding.Sha256);
                if (entry is null)
                {
                    return;
                }

                fileName = entry.FileName;
                data = QuarantineStore.ReadBytes(entry.Id);
            }
            else if (finding.InArchive)
            {
                return;
            }
            else
            {
                fileName = finding.FileName;
                data = await File.ReadAllBytesAsync(finding.Path);
            }

            var ctx = new SampleUploadContext
            {
                FileName = fileName,
                Data = data,
                Sha256 = finding.Sha256,
                Verdict = finding.Verdict,
                Score = finding.Score,
                Threshold = finding.Threshold,
                Note = finding.Note,
                Tags = finding.Tags.ToList(),
                ModelName = finding.ModelName,
                SandboxVerdict = finding.SandboxVerdict,
                SandboxScore = finding.SandboxScore,
                SandboxSummary = finding.SandboxSummary,
                OriginalPath = finding.Path,
                DetectedAt = new DateTimeOffset(finding.Time)
            };

            var result = await SampleRepoService.UploadAsync(provider, ctx);
            AuditLog.Write("share", "auto-upload", true,
                result.AlreadyExists ? $"exists:{result.SampleUrl}" : $"{provider} {result.PrUrl}");
        }
        catch (Exception ex)
        {
            AuditLog.Write("share", "auto-upload", false, ex.Message);
        }
    }
}