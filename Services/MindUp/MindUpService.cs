using System.Text.Json;
using WindGird.UI.Services;

namespace WindGird.UI.Services.MindUp;

/// <summary>MindUp 本地持久化状态：只保存统计与自适应阈值修正，不上传任何数据。</summary>
public sealed class MindUpState
{
    public double ThresholdDelta { get; set; }
    public long ObservedScans { get; set; }
    public long MaliciousScans { get; set; }
    public long FalsePositiveSignals { get; set; }
    public long MaliciousConfirmSignals { get; set; }
    public long PopupBlocks { get; set; }
    public Dictionary<string, int> LearnedAdProcesses { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, int> LearnedAdTitles { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public DateTimeOffset LastUpdated { get; set; } = DateTimeOffset.Now;
}

public sealed record MindUpStrengthInfo(int Level, string Name, string Description, double MaxDelta, double FalsePositiveStep, double ConfirmStep);

/// <summary>
/// MindUp 机器自主学习系统（27H2）。
/// 负责两件事：
///  1) 扫描反馈自适应：持续观察扫描结果与用户的“加入信任/确认隔离”反馈，微调判定阈值，减少误报；
///  2) 弹窗拦截学习：记录被拦截的广告弹窗进程与标题特征，供弹窗拦截器提高后续命中率。
/// 学习强度 5 档：1 档只观察，2~5 档逐步增强；默认 4 档（积极推进）。
/// </summary>
public sealed class MindUpService
{
    public static MindUpService Instance { get; } = new();

    public static IReadOnlyList<MindUpStrengthInfo> Strengths { get; } = new[]
    {
        new MindUpStrengthInfo(1, "静默观察", "只记录扫描统计与广告拦截样本，不改变任何判定阈值。", 0.000, 0.0000, 0.0000),
        new MindUpStrengthInfo(2, "轻度学习", "根据用户反馈做极小幅度阈值修正（最大 ±0.010），优先保持检出率。", 0.010, 0.0005, 0.0003),
        new MindUpStrengthInfo(3, "标准学习", "平衡误报与检出，适合大多数日常使用（最大 ±0.020）。", 0.020, 0.0010, 0.0006),
        new MindUpStrengthInfo(4, "积极推进", "默认档位：更快吸收用户信任/隔离反馈并调整阈值（最大 ±0.030），同时持续学习广告弹窗特征。", 0.030, 0.0020, 0.0012),
        new MindUpStrengthInfo(5, "极强进化", "学习速度最快（最大 ±0.050），适合愿意用判定灵敏度换取更少误报的高强度用户。", 0.050, 0.0035, 0.0020)
    };

    private readonly object _gate = new();
    private MindUpState _state = new();
    private int _pendingSaves;
    private bool _loaded;

    private static string FilePath => Path.Combine(AppSettings.DataDirectory, "mindup.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private MindUpService()
    {
        Load();
    }

    public void Start() => Reload();

    /// <summary>设置保存或切换强度后重新读取，确保新档位立即生效。</summary>
    public void Reload()
    {
        lock (_gate)
        {
            LoadUnsafe();
            NormalizeDeltaUnsafe();
        }
    }

    private void Load()
    {
        lock (_gate)
        {
            LoadUnsafe();
        }
    }

    private void LoadUnsafe()
    {
        if (_loaded)
        {
            return;
        }

        _loaded = true;
        try
        {
            if (File.Exists(FilePath))
            {
                var json = File.ReadAllText(FilePath);
                _state = JsonSerializer.Deserialize<MindUpState>(json, JsonOptions) ?? new MindUpState();
                _state.LearnedAdProcesses = new Dictionary<string, int>(_state.LearnedAdProcesses ?? [], StringComparer.OrdinalIgnoreCase);
                _state.LearnedAdTitles = new Dictionary<string, int>(_state.LearnedAdTitles ?? [], StringComparer.OrdinalIgnoreCase);
            }
        }
        catch
        {
            _state = new MindUpState();
        }
    }

    public int CurrentLevel => Math.Clamp(AppSettings.Current.MindUpStrength, 1, 5);

    public static MindUpStrengthInfo InfoFor(int level) =>
        Strengths[Math.Clamp(level, 1, 5) - 1];

    public string CurrentDescription => InfoFor(CurrentLevel).Description;

    /// <summary>给扫描器使用的自适应阈值；关闭 MindUp 或 1 档时原样返回。</summary>
    public double AdjustThreshold(double baseThreshold)
    {
        var c = AppSettings.Current;
        if (!c.MindUpEnabled || c.MindUpStrength <= 1)
        {
            return baseThreshold;
        }

        lock (_gate)
        {
            var info = InfoFor(CurrentLevel);
            var delta = Math.Clamp(_state.ThresholdDelta, -info.MaxDelta, info.MaxDelta);
            return Math.Clamp(baseThreshold + delta, 0.5, 0.9999);
        }
    }

    public double CurrentDelta
    {
        get
        {
            lock (_gate)
            {
                var info = InfoFor(CurrentLevel);
                return AppSettings.Current.MindUpEnabled
                    ? Math.Clamp(_state.ThresholdDelta, -info.MaxDelta, info.MaxDelta)
                    : 0;
            }
        }
    }

    /// <summary>每次 PE 模型推理后调用；只累计统计，不会自动把未知文件拉白。</summary>
    public void ObserveScan(string modelFileName, double score, string verdict)
    {
        lock (_gate)
        {
            _state.ObservedScans++;
            if (string.Equals(verdict, "malicious", StringComparison.OrdinalIgnoreCase))
            {
                _state.MaliciousScans++;
            }

            _state.LastUpdated = DateTimeOffset.Now;
            if (++_pendingSaves >= 25)
            {
                _pendingSaves = 0;
                SaveUnsafe();
            }
        }
    }

    /// <summary>用户把一个被判可疑/恶意的文件加入信任区：视为一次误报反馈。</summary>
    public void RecordFalsePositive(string fileName, double score)
    {
        lock (_gate)
        {
            var c = AppSettings.Current;
            _state.FalsePositiveSignals++;
            if (c.MindUpEnabled && c.MindUpStrength > 1)
            {
                var info = InfoFor(CurrentLevel);
                _state.ThresholdDelta = Math.Clamp(_state.ThresholdDelta + info.FalsePositiveStep, -info.MaxDelta, info.MaxDelta);
            }
            _state.LastUpdated = DateTimeOffset.Now;
            SaveUnsafe();
        }

        try
        {
            AuditLog.Write("mindup", $"learn-false-positive {fileName}", true,
                $"score={score:0.000000} level={CurrentLevel} delta={CurrentDelta:+0.000000;-0.000000;0}");
        }
        catch { }
    }

    /// <summary>文件被确认隔离（高置信恶意）：视为一次恶意确认反馈。</summary>
    public void RecordMaliciousConfirmed(string fileName, double score)
    {
        lock (_gate)
        {
            var c = AppSettings.Current;
            _state.MaliciousConfirmSignals++;
            if (c.MindUpEnabled && c.MindUpStrength > 1)
            {
                var info = InfoFor(CurrentLevel);
                _state.ThresholdDelta = Math.Clamp(_state.ThresholdDelta - info.ConfirmStep, -info.MaxDelta, info.MaxDelta);
            }
            _state.LastUpdated = DateTimeOffset.Now;
            SaveUnsafe();
        }
    }

    public void RecordPopupBlocked(string processName, string title)
    {
        lock (_gate)
        {
            _state.PopupBlocks++;
            if (!string.IsNullOrWhiteSpace(processName))
            {
                var key = processName.Trim();
                _state.LearnedAdProcesses[key] = _state.LearnedAdProcesses.GetValueOrDefault(key) + 1;
            }

            var token = NormalizeTitleToken(title);
            if (token.Length > 0)
            {
                _state.LearnedAdTitles[token] = _state.LearnedAdTitles.GetValueOrDefault(token) + 1;
            }

            _state.LastUpdated = DateTimeOffset.Now;
            SaveUnsafe();
        }
    }

    /// <summary>弹窗拦截器查询历史学习到的进程/标题特征，返回额外置信分。</summary>
    public int PopupLearnedBonus(string processName, string title)
    {
        lock (_gate)
        {
            var bonus = 0;
            if (!string.IsNullOrWhiteSpace(processName) &&
                _state.LearnedAdProcesses.TryGetValue(processName.Trim(), out var procHits) && procHits > 0)
            {
                bonus += Math.Min(25, 8 + procHits * 3);
            }

            var token = NormalizeTitleToken(title);
            if (token.Length > 0 && _state.LearnedAdTitles.TryGetValue(token, out var titleHits) && titleHits > 0)
            {
                bonus += Math.Min(20, 6 + titleHits * 2);
            }

            return bonus;
        }
    }

    public string StatusText
    {
        get
        {
            lock (_gate)
            {
                var info = InfoFor(CurrentLevel);
                var c = AppSettings.Current;
                var delta = CurrentDelta;
                return $"学习强度：{info.Level} 档 · {info.Name}{(c.MindUpEnabled ? "" : "（已关闭）")} | "
                    + $"已观察扫描 {_state.ObservedScans} 次 · 误报反馈 {_state.FalsePositiveSignals} 次 · 恶意确认 {_state.MaliciousConfirmSignals} 次 | "
                    + $"阈值修正 {delta:+0.0000;-0.0000;0.0000} · 广告弹窗学习 {_state.PopupBlocks} 次";
            }
        }
    }

    private void NormalizeDeltaUnsafe()
    {
        if (!AppSettings.Current.MindUpEnabled || CurrentLevel <= 1)
        {
            return;
        }

        var info = InfoFor(CurrentLevel);
        _state.ThresholdDelta = Math.Clamp(_state.ThresholdDelta, -info.MaxDelta, info.MaxDelta);
    }

    private static string NormalizeTitleToken(string? title)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            return string.Empty;
        }

        var t = title.Trim();
        if (t.Length > 48)
        {
            t = t[..48];
        }

        return t.ToLowerInvariant();
    }

    private void SaveUnsafe()
    {
        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(_state, JsonOptions));
        }
        catch
        {
            // 统计写盘失败不应影响扫描/防护
        }
    }
}
