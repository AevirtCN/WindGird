namespace WindGird.UI.Services.Engine;

/// <summary>一个可选的本地检测模型。随程序分发的 onnx 都要在这里登记。</summary>
public sealed class ModelOption
{
    public string Id { get; init; } = "v3.2";
    public string Name { get; init; } = string.Empty;
    public string FileName { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string Advice { get; init; } = string.Empty;
    public string Metrics { get; init; } = string.Empty;
    public double DefaultThreshold { get; init; } = 0.90;
    public int Parameters { get; init; } = 1974529;

    public override string ToString() => Name;
}

/// <summary>推理强度：决定并发线程数、以及是否启用重型深度检测。</summary>
public enum InferenceStrength
{
    Fast = 0,
    Balanced = 1,
    Deep = 2
}

public sealed class StrengthOption
{
    public InferenceStrength Level { get; init; }
    public string Name { get; init; } = string.Empty;
    public string Tagline { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string Advice { get; init; } = string.Empty;
    public int Workers { get; init; } = 2;
    public bool AllowDepthChecks { get; init; } = true;
    public int ArchiveDepth { get; init; } = 1;
    public long ArchiveMaxBytes { get; init; } = 512L * 1024 * 1024;
    public int ArchiveMaxFiles { get; init; } = 4000;

    public override string ToString() => Name;
}

public static class ModelCatalog
{
    public static IReadOnlyList<ModelOption> Models { get; } = new[]
    {
        new ModelOption
        {
            Id = "v3.2",
            Name = "Availtr V3.2-Ultra",
            FileName = "availtr_v3.2_ultra.onnx",
            Description = "当前主力模型。在 V3.1 的基础上做了增量训练，并修正了 C# 与训练侧的特征口径，对加壳、混淆、伪装型 PE 更敏感，同时把系统文件误报压得很低。",
            Advice = "推荐日常使用。在 800 个真实系统 PE 上误报 0.25%，theZoo 样本检出 96.5%（阈值 0.90）；推理速度与 V3.1 相同。",
            Metrics = "AUC 0.99964 · 检出 96.48% · 误报 0.25% @0.90",
            DefaultThreshold = 0.90
        },
        new ModelOption
        {
            Id = "v3.1",
            Name = "Availtr V3.1-Ultra",
            FileName = "availtr_v3.1_ultra.onnx",
            Description = "上一代模型。AUC 0.965，对老式、特征明显的恶意 PE 仍有稳定检出，适合与 V3.2 的结论做对照复核或排障。",
            Advice = "仅建议用于对比复核。它需要更严格的阈值（0.994091），套用 0.90 会把误报放大到 30% 以上；日常扫描请用 V3.2。",
            Metrics = "AUC 0.96515 · 检出 68% · 误报 1.0% @0.994091",
            DefaultThreshold = 0.994091
        }
    };

    public static ModelOption Default => Models[0];

    public static ModelOption Get(string? id) =>
        Models.FirstOrDefault(m => string.Equals(m.Id, id, StringComparison.OrdinalIgnoreCase)) ?? Default;

    public static int IndexOf(string? id)
    {
        for (var i = 0; i < Models.Count; i++)
        {
            if (string.Equals(Models[i].Id, id, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return 0;
    }

    public static StrengthOption GetStrength(InferenceStrength level)
    {
        var cores = Math.Max(1, Environment.ProcessorCount);
        return level switch
        {
            InferenceStrength.Fast => new StrengthOption
            {
                Level = InferenceStrength.Fast,
                Name = "轻量",
                Tagline = "低占用 · 最快",
                Description = $"使用 {WgCompat.Clamp(cores / 2, 1, 2)} 个线程，只做 PE 模型推理 + 基础文件校验，跳过压缩包解包、叠加数据与熵值分析。",
                Advice = "适合老机器、扫描超大目录时快速过一遍。速度快但会漏掉“白文件里藏黑文件”的叠加数据、压缩包内样本和宏文档，不建议作为唯一一次安全检查。",
                Workers = WgCompat.Clamp(cores / 2, 1, 2),
                AllowDepthChecks = false,
                ArchiveDepth = 0,
                ArchiveMaxBytes = 0,
                ArchiveMaxFiles = 0
            },
            InferenceStrength.Balanced => new StrengthOption
            {
                Level = InferenceStrength.Balanced,
                Name = "均衡",
                Tagline = "推荐 · 多线程 + 深度检测",
                Description = $"使用 {WgCompat.Clamp(cores / 2, 2, 8)} 个线程并行扫描，启用熵值检测、数据叠加扫描，并对压缩包做一层解包扫描。",
                Advice = "日常首选。几万文件的系统关键目录通常一两分钟就能扫完，同时覆盖 PE、图片/PDF/Office 叠加隐藏数据、压缩包内样本与宏文档。",
                Workers = WgCompat.Clamp(cores / 2, 2, 8),
                AllowDepthChecks = true,
                ArchiveDepth = 1,
                ArchiveMaxBytes = 512L * 1024 * 1024,
                ArchiveMaxFiles = 4000
            },
            _ => new StrengthOption
            {
                Level = InferenceStrength.Deep,
                Name = "深度",
                Tagline = "全核 · 嵌套解包 · 最彻底",
                Description = $"占满全部 {WgCompat.Clamp(cores, 2, 32)} 个线程，启用全部检测项，压缩包允许嵌套解包 2 层，解包上限放宽到 1 GB。",
                Advice = "适合对可疑目录、下载目录、整个数据盘做彻查，或在排查漏报时使用。CPU 占用最高，全盘扫描时间会明显缩短但风扇可能会响。",
                Workers = WgCompat.Clamp(cores, 2, 32),
                AllowDepthChecks = true,
                ArchiveDepth = 2,
                ArchiveMaxBytes = 1024L * 1024 * 1024,
                ArchiveMaxFiles = 8000
            }
        };
    }
}