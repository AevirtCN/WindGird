namespace WindGird.UI.Services.Pe;

/// <summary>一次本地推理的结论（与 UI 解耦，命令行工具也能直接用）。</summary>
public sealed class ScanOutcome
{
    public string Verdict { get; set; } = "clean";
    public double Score { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public double Threshold { get; set; } = 0.90;
    public int FeatureDim { get; set; }

    /// <summary>结论附注（例如"发布者签名已信任，跳过模型判定"）。</summary>
    public string Note { get; set; } = string.Empty;

    public bool IsMalicious => Verdict == "malicious";
}

