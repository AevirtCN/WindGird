namespace WindGird.UI.Services.Engine;

/// <summary>一个可选的本地检测模型。随程序分发的 onnx 都要在这里登记。</summary>
public sealed class ModelOption
{
    public string Id { get; init; } = "speedy";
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
    /// <summary>
    /// 模型目录：V3.3 世代为内置主力（Speedy 默认），新增 V3.3 全量模型，保留旧 V3.2 各档与 M1 供切换。
    /// V3.3 指标来自 2026-12-31 新语料评估（官方安装程序 32、新良性 1,018、EMBER2024 test 68,738）。
    /// 注：本程序只对 PE 文件做模型推理，PDF 等非 PE 走叠加/熵值/沙箱检测，所以 PDF 误报率不影响此处的选型。
    /// </summary>
    public static IReadOnlyList<ModelOption> Models { get; } = new[]
    {
        new ModelOption
        {
            Id = "speedy",
            Name = "Availtr V3.3-Speedy",
            FileName = "availtr_v3.3_speedy.onnx",
            Description = "V3.3 世代默认主力模型。由 V3.3 蒸馏得到，补齐现代官方安装程序与良性 PE 训练；对软件安装程序误报大幅降低，对加壳、混淆、伪装型 PE 保持检出。",
            Advice = "推荐日常使用（默认）。阈值 0.90 下：32 个官方安装程序全部低于 0.90（最高 0.315），新良性 holdout 误报 0.20%，EMBER2024 测试集误报 0.59%、检出 94.90%。",
            Metrics = "AUC 0.9802（新 holdout）· EMBER 良性误报 0.59% @0.90 · 安装程序 0 误报",
            DefaultThreshold = 0.90
        },
        new ModelOption
        {
            Id = "v3.3",
            Name = "Availtr V3.3",
            FileName = "availtr_v3.3.onnx",
            Description = "V3.3 全量模型。由 V3.2 Turbo 增量训练，加入官方安装程序、PortableApps、Sysinternals、Benign-NET、Assemblage 良性与现代恶意语料。",
            Advice = "备选全量模型。阈值 0.90 下：32 个官方安装程序全部低于 0.90（最高 0.628），新良性 holdout 误报 0.20%，EMBER2024 测试集误报 0.58%、检出 94.72%。",
            Metrics = "AUC 0.9801（新 holdout）· EMBER 良性误报 0.58% @0.90 · 安装程序 0 误报",
            DefaultThreshold = 0.90
        },
        new ModelOption
        {
            Id = "max",
            Name = "Availtr V3.2-Max",
            FileName = "availtr_v3.2_max.onnx",
            Description = "V3.2 世代 PE 高精度模型（由 Max 初始化续训）。对 PE 结构特征更敏感，适合做二次复核。",
            Advice = "只建议用于 PE 复核或与 Speedy 对照：0.90 下 EMBER 良性误报 0.21%–0.46%，略高于 Speedy；不要喂 PDF 等非 PE。",
            Metrics = "AUC 0.99720 · TPR@FPR=1e-3 82.55% · EMBER 良性误报 0.46% @0.90",
            DefaultThreshold = 0.90
        },
        new ModelOption
        {
            Id = "turbo",
            Name = "Availtr V3.2-Turbo",
            FileName = "availtr_v3.2_turbo.onnx",
            Description = "V3.2 全模态教师模型（Win64 / Win32 / PDF 混合训练），对 PE 与文档类样本都有覆盖。",
            Advice = "备选模型。0.90 下 EMBER 良性误报 0.17%，与 Speedy 相当；注意其训练集含 Win64/Win32 验证周，离线指标偏乐观。",
            Metrics = "AUC 0.99500 · TPR@FPR=1e-3 89.80% · EMBER 良性误报 0.17% @0.90",
            DefaultThreshold = 0.90
        },
        new ModelOption
        {
            Id = "m1",
            Name = "Availtr M1",
            FileName = "availtr_m1.onnx",
            Description = "独立架构的轻量模型（M1），训练数据覆盖 PE 与 PDF，打分整体保守。",
            Advice = "保守模式：阈值 0.90 下 PDF 良性零误报、PE 良性误报 0.19%–0.21%，适合用来复核 Speedy 的告警是否为误报。",
            Metrics = "AUC 0.98271 · TPR@FPR=1e-3 82.05% · EMBER 良性误报 0.21% @0.90",
            DefaultThreshold = 0.90
        },
        new ModelOption
        {
            Id = "ultra",
            Name = "Availtr V3.2-Ultra",
            FileName = "availtr_v3.2_ultra.onnx",
            Description = "V3.2 初代 Ultra，也是旧版 V1.1.5 的默认模型。对 PE 的检出能力仍可用，但同阈值下误报高于 Speedy / Max。",
            Advice = "沿用旧版习惯时可选；日常优先 Speedy，高精度复核选 Max。阈值 0.90。",
            Metrics = "AUC 0.99662 · TPR@FPR=1e-3 79.06% · EMBER 良性误报 0.47% @0.90",
            DefaultThreshold = 0.90
        },
        new ModelOption
        {
            Id = "v3.2-base",
            Name = "Availtr V3.2",
            FileName = "availtr_v3.2.onnx",
            Description = "V3.2 基础版（未做 Turbo / Speedy 蒸馏），保留用于对照与排障。",
            Advice = "仅建议作对照参考：同等阈值下误报高于 Speedy / Max（0.65% @0.90）。",
            Metrics = "AUC 0.99593 · TPR@FPR=1e-3 78.15% · EMBER 良性误报 0.65% @0.90",
            DefaultThreshold = 0.90
        }
    };

    /// <summary>旧版（V1.1.5 及以前）保存的 ModelId 到 V1.2.0 模型目录的映射。</summary>
    public static string? MigrateLegacyId(string? legacyId) => legacyId switch
    {
        null or "" => null,
        "v3.2" => "ultra",
        "v3.1" => "ultra",
        _ => null
    };

    public static bool IsKnownId(string? id) =>
        !string.IsNullOrEmpty(id) && Models.Any(m => string.Equals(m.Id, id, StringComparison.OrdinalIgnoreCase));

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
                Description = $"使用 {WgCompat.Clamp(cores / 2, 2, 4)} 个线程，只做 PE 模型推理 + 基础文件校验，跳过压缩包解包、叠加数据与熵值分析。",
                Advice = "适合老机器、扫描超大目录时快速过一遍。速度快但会漏掉“白文件里藏黑文件”的叠加数据、压缩包内样本和宏文档，不建议作为唯一一次安全检查。",
                Workers = WgCompat.Clamp(cores / 2, 2, 4),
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
                Description = $"使用 {WgCompat.Clamp(cores, 4, 16)} 个线程并行扫描，启用熵值检测、数据叠加扫描，并对压缩包做一层解包扫描。",
                Advice = "日常首选。几万文件的系统关键目录通常一两分钟就能扫完，同时覆盖 PE、图片/PDF/Office 叠加隐藏数据、压缩包内样本与宏文档。",
                Workers = WgCompat.Clamp(cores, 4, 16),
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