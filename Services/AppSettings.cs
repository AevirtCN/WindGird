using System.Text.Json;
using System.Text.Json.Serialization;
using WindGird.UI.Services.Engine;

namespace WindGird.UI.Services;

/// <summary>可调项。全部落盘到 %LOCALAPPDATA%\WindGird\settings.json。</summary>
public sealed class AppSettingsData
{
    /// <summary>单次扫描的超时（秒）。超过后取消本次推理。</summary>
    public int TimeoutSeconds { get; set; } = 60;

    /// <summary>判定阈值。默认 0.90：V3.3-Speedy 的工作点，现代安装程序与 EMBER 良性误报均低于 1%。</summary>
    public double MaliciousThreshold { get; set; } = 0.90;

    /// <summary>
    /// 写入这份配置时的模型代号。换模型后阈值量纲会变，
    /// 老配置里的阈值必须跟着迁到新默认值，否则会把检出率白白压掉一截。
    /// </summary>
    public string ModelTag { get; set; } = "";

    public int HistoryLimit { get; set; } = 200;

    public string Theme { get; set; } = "Dark";

    /// <summary>实时防护：挂在用户热目录上，文件落地即检测。默认开启。</summary>
    public bool RealtimeProtection { get; set; } = true;

    /// <summary>命中信任区时直接放行，跳过推理（默认关闭：仍然推理，只是不触发隔离）。</summary>
    public bool SkipTrustedScan { get; set; }

    /// <summary>由受信任发布者（本程序钉死指纹 / Microsoft Corporation）签名的文件直接放行（默认开）。</summary>
    public bool TrustSignedPublisher { get; set; } = true;

    /// <summary>钉死的发布者证书指纹；换证书只改这里。</summary>
    public string TrustedPublisherThumbprint { get; set; } =
        WindGird.UI.Services.Security.AuthenticodeTrust.DefaultPublisherThumbprint;

    /// <summary>
    /// 危险操作验证时是否切到独立内核桌面（实验项，默认关闭）。
    /// 关：在当前桌面上做全屏遮罩——能看见、能输入，任何环境都能用。
    /// 开：CreateDesktopW + SwitchDesktop，隔离性最强，但门桌面上没有 DWM 合成，
    /// GDI 自绘可能拖死消息循环，远程软件也只镜像 Default 桌面（表现为白屏）。
    /// 开了也仍有 45 秒无输入自动切回 + 看门进程兜底。
    /// </summary>
    public bool UseIndependentDesktop { get; set; }

    /// <summary>扫描页右侧实时推理日志（默认开启）。也可以在扫描页手动折叠。</summary>
    public bool LiveLogEnabled { get; set; } = true;

    /// <summary>当前扫描使用的模型代号，见 ModelCatalog.Models（V1.2.0 默认 speedy）。</summary>
    public string ModelId { get; set; } = "speedy";

    /// <summary>推理强度：0 轻量 / 1 均衡 / 2 深度。</summary>
    public int InferenceStrength { get; set; } = 1;

    /// <summary>压缩包扫描：内嵌 7-Zip 内核解包后扫描包内文件。</summary>
    public bool ArchiveScanEnabled { get; set; } = true;

    /// <summary>数据叠加扫描：图片 / PDF / Office 文档尾部附加数据与内嵌 PE、宏。</summary>
    public bool OverlayScanEnabled { get; set; } = true;

    /// <summary>熵值检测：识别加密 / 高熵载荷。</summary>
    public bool EntropyCheckEnabled { get; set; } = true;

    /// <summary>沙箱检测：模型未命中但熵值 / 高危 API 字符串 / 叠加数据引擎发现可疑时，送沙箱做行为复核并决定是否隔离。</summary>
    public bool SandboxCheckEnabled { get; set; } = true;

    /// <summary>沙箱观察窗口（秒）。窗口结束后强制结束样本进程树。</summary>
    public int SandboxTimeoutSeconds { get; set; } = 6;

    /// <summary>增量扫描缓存：同模型/阈值/策略下，跳过未变化的干净文件。</summary>
    public bool IncrementalScanEnabled { get; set; } = true;

    /// <summary>全局液态玻璃（桌面虚化背景 + 低白度控件磨砂）。</summary>
    public bool LiquidGlassEnabled { get; set; } = true;

    /// <summary>V1.3.8：背景透明度（0~100，数值越大背景层越不透明；默认 75%）。</summary>
    public double BackgroundOpacity { get; set; } = 75;

    /// <summary>V1.3.8：系统 Acrylic 磨砂程度（0~100，默认 30%）。</summary>
    public double FrostIntensity { get; set; } = 30;

    /// <summary>V1.3.8：玻璃表面透明程度（0~100，0 = 全透明，100 = 最明显白玻璃；默认 65%）。</summary>
    public double GlassOpacity { get; set; } = 65;

    /// <summary>V1.3.8：玻璃卡片/面板圆角（0~32px，默认 12px）。</summary>
    public double GlassCornerRadius { get; set; } = 12;

    /// <summary>V1.3.8：其他圆角，包括按钮、控件、流体云与通知卡片（0~32px，默认 12px）。</summary>
    public double OtherCornerRadius { get; set; } = 12;

    /// <summary>浏览器下载提前检测与恶意阻断（Edge / Chrome / Firefox）。</summary>
    public bool BrowserDownloadGuardEnabled { get; set; } = true;

    /// <summary>27H2：强力弹窗广告拦截（WinEventHook 监控新窗口并自动关闭广告弹窗）。默认开启。</summary>
    public bool PopupAdBlockEnabled { get; set; } = true;

    /// <summary>27H2：MindUp 机器自主学习系统开关。默认开启。</summary>
    public bool MindUpEnabled { get; set; } = true;

    /// <summary>27H2：MindUp 学习强度 1~5 档，默认 4 档（积极推进）。</summary>
    public int MindUpStrength { get; set; } = 4;

    /// <summary>
    /// 27H2：文件回滚保险库 RollbackVault 的容量上限（MB）。同一开机周期只保留一个会话，
    /// 超出上限后不再把更多文件镜像进基线，避免反复启动或大目录把磁盘写满。默认 1024 MB。
    /// </summary>
    public int RollbackVaultMaxMb { get; set; } = 1024;

    /// <summary>
    /// V1.4.1：检测到 ClassIsland 顶部主栏时，WindGird 流体云自动下移到其下方避让。
    /// 不接管、不隐藏、不修改 ClassIsland。
    /// </summary>
    public bool AvoidClassIslandOverlap { get; set; } = true;

    // ================= V1.5.0 OneSync 技术 =================

    /// <summary>OneSync 网页防护：导航前拦截高置信度钓鱼/恶意下载页面。</summary>
    public bool WebProtectionEnabled { get; set; } = true;

    /// <summary>OneSync Edge 扩展全自动安装：生成签名 CRX 并写 Edge 外部扩展/策略注册表。</summary>
    public bool AutoInstallEdgeExtension { get; set; } = true;

    /// <summary>OneSync 私有虚拟显存补充池：仅在用户开启且显存接近溢出时，用内存镜像部分模型。</summary>
    public bool VirtualVramEnabled { get; set; }

    /// <summary>OneSync 防护录像：最近 10 秒环形缓冲，检测到危险操作才落盘；默认关闭需用户主动开启。</summary>
    public bool ProtectionRecordingEnabled { get; set; }

    /// <summary>V1.1.5：开机自动启动 WindGird（当前用户 Run 项，无需管理员）。</summary>
    public bool StartWithWindows { get; set; } = true;

    /// <summary>
    /// V1.2.4：OTA 热更新策略。
    /// auto   = 自动检查、自动下载并在校验签名后自动安装（默认）；
    /// prompt = 自动检查并在后台下载，下载完成后提示用户点击安装；
    /// off    = 不自动检查/下载/安装（仍可在设置页手动检查）。
    /// </summary>
    public string UpdateMode { get; set; } = "auto";

    /// <summary>V1.3.4：OTA 后台自动检查间隔（分钟），默认 5 分钟。</summary>
    public int UpdateCheckIntervalMinutes { get; set; } = 5;

    /// <summary>旧版（V1.2.1~V1.2.3）的自动检查开关，仅用于升级时迁移到 UpdateMode。</summary>
    public bool AutoCheckUpdates { get; set; } = true;

    // ================= 首次启动引导（OOBE）与样本共享 =================

    /// <summary>是否已经完成首次启动引导。未完成时启动会先打开 OOBE。</summary>
    public bool OobeCompleted { get; set; }

    /// <summary>是否同意把发现的病毒样本上传到公开样本库。默认关闭，必须在界面明确同意。</summary>
    public bool SampleUploadConsent { get; set; }

    /// <summary>扫描/隔离区发现样本时是否自动上传（默认关闭，仅在已同意并绑定账户后生效）。</summary>
    public bool AutoUploadSamples { get; set; }

    /// <summary>优先使用的样本库平台：github / gitee。</summary>
    public string PreferredUploadProvider { get; set; } = "github";

    /// <summary>目标样本库仓库的 owner / repo（用户自己的仓库）。</summary>
    public string SampleRepoOwner { get; set; } = "AevirtCN";

    public string SampleRepoName { get; set; } = "WindGird-Features";

    /// <summary>单个样本允许上传的最大体积（MB）。</summary>
    public int SampleMaxSizeMb { get; set; } = 24;

    /// <summary>GitHub OAuth App Client ID（Device Flow 只需要 Client ID）。</summary>
    public string GitHubOAuthClientId { get; set; } = "";

    /// <summary>Gitee OAuth 应用配置（Authorization Code 需要 Client ID / Secret / 回调地址）。</summary>
    public string GiteeOAuthClientId { get; set; } = "";

    public string GiteeOAuthClientSecret { get; set; } = "";

    public string GiteeOAuthRedirectUri { get; set; } = "http://127.0.0.1:18320/oauth/gitee/callback";
}

public static class AppSettings
{
    private static readonly string Dir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WindGird");

    private static readonly string FilePath = Path.Combine(Dir, "settings.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static AppSettingsData Current { get; private set; } = new();

    /// <summary>保存后触发，供界面刷新提示。</summary>
    public static event Action? Saved;

    static AppSettings() => Load();

    public static void Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var json = File.ReadAllText(FilePath);
                Current = JsonSerializer.Deserialize<AppSettingsData>(json, JsonOptions) ?? new AppSettingsData();

                // V1.2.3 → V1.2.4：旧配置只有 AutoCheckUpdates(bool)。
                // 没有 UpdateMode 字段时，按旧开关迁移：开 → 默认自动下载并更新，关 → 不自动更新。
                try
                {
                    using var doc = JsonDocument.Parse(json);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                        !doc.RootElement.TryGetProperty("UpdateMode", out _))
                    {
                        Current.UpdateMode = Current.AutoCheckUpdates ? "auto" : "off";
                    }
                }
                catch
                {
                    // 配置不是合法 JSON 时走默认值
                }
            }
        }
        catch
        {
            // 配置损坏不该阻止启动，直接回落默认值
            Current = new AppSettingsData();
        }

        // 换模型目录（V1.1.5 → V1.2.0：两模型 → V3.2 全系 + M1）时：
        // 1) 旧 ModelId 迁移到新目录里的同款模型（v3.2 → ultra，已下架的 v3.1 → ultra）；
        // 2) 阈值迁到该模型在新目录里的推荐工作点（旧 0.994091 等量纲不通用）。
        var tagChanged = !string.Equals(Current.ModelTag, CurrentModelTag, StringComparison.Ordinal);
        if (tagChanged)
        {
            var migrated = ModelCatalog.MigrateLegacyId(Current.ModelId);
            if (migrated is not null)
            {
                Current.ModelId = migrated;
            }

            // V3.2 世代的主力档位（turbo / max / ultra / v3.2-base）升级后迁移到 V3.3 默认主力，
            // 避免继续沿用对安装程序误报偏高的旧档；M1 与显式选择保留。
            var oldId = Current.ModelId?.Trim().ToLowerInvariant();
            if (oldId is "turbo" or "max" or "ultra" or "v3.2-base" or "v3.2" or "v3.1")
            {
                Current.ModelId = ModelCatalog.Default.Id;
            }

            Current.ModelTag = CurrentModelTag;
        }

        var oldPin = Current.TrustedPublisherThumbprint;
        Normalize();
        var pinChanged = !string.Equals(oldPin, Current.TrustedPublisherThumbprint, StringComparison.OrdinalIgnoreCase);

        if (tagChanged)
        {
            Current.MaliciousThreshold = ModelCatalog.Get(Current.ModelId).DefaultThreshold;
        }

        if (tagChanged || pinChanged)
        {
            try
            {
                SaveQuietly();
            }
            catch
            {
                // 写盘失败不影响本次运行
            }
        }
    }

    /// <summary>当前随程序分发的模型目录代号；换模型目录时同步改这里。</summary>
    public const string CurrentModelTag = "v3.3";

    private static void SaveQuietly()
    {
        Directory.CreateDirectory(Dir);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(Current, JsonOptions));
    }

    public static void Save()
    {
        Normalize();
        Directory.CreateDirectory(Dir);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(Current, JsonOptions));
        Saved?.Invoke();
    }

    public static void Reset()
    {
        Current = new AppSettingsData();
        Save();
    }

    private static void Normalize()
    {
        var c = Current;

        c.TimeoutSeconds = WgCompat.Clamp(c.TimeoutSeconds, 5, 600);
        c.MaliciousThreshold = WgCompat.Clamp(c.MaliciousThreshold, 0.5, 0.99999);
        c.HistoryLimit = WgCompat.Clamp(c.HistoryLimit, 20, 5000);

        if (c.Theme is not ("System" or "Light" or "Dark"))
        {
            c.Theme = "System";
        }

        if (string.IsNullOrEmpty(c.ModelTag))
        {
            c.ModelTag = CurrentModelTag;
        }

        var legacyId = ModelCatalog.MigrateLegacyId(c.ModelId);
        if (legacyId is not null)
        {
            c.ModelId = legacyId;
        }

        if (!ModelCatalog.IsKnownId(c.ModelId))
        {
            c.ModelId = ModelCatalog.Default.Id;
        }

        c.InferenceStrength = WgCompat.Clamp(c.InferenceStrength, 0, 2);
        c.MindUpStrength = WgCompat.Clamp(c.MindUpStrength, 1, 5);
        c.RollbackVaultMaxMb = WgCompat.Clamp(c.RollbackVaultMaxMb, 64, 4096);
        c.SandboxTimeoutSeconds = WgCompat.Clamp(c.SandboxTimeoutSeconds, 2, 20);

        c.BackgroundOpacity = double.IsNaN(c.BackgroundOpacity) ? 75 : WgCompat.Clamp(c.BackgroundOpacity, 0, 100);
        c.FrostIntensity = double.IsNaN(c.FrostIntensity) ? 30 : WgCompat.Clamp(c.FrostIntensity, 0, 100);
        c.GlassOpacity = double.IsNaN(c.GlassOpacity) ? 65 : WgCompat.Clamp(c.GlassOpacity, 0, 100);
        c.GlassCornerRadius = double.IsNaN(c.GlassCornerRadius) ? 12 : WgCompat.Clamp(c.GlassCornerRadius, 0, 32);
        c.OtherCornerRadius = double.IsNaN(c.OtherCornerRadius) ? 12 : WgCompat.Clamp(c.OtherCornerRadius, 0, 32);

        if (c.UpdateMode is not ("auto" or "prompt" or "off"))
        {
            c.UpdateMode = "auto";
        }

        c.AutoCheckUpdates = !string.Equals(c.UpdateMode, "off", StringComparison.OrdinalIgnoreCase);
        c.UpdateCheckIntervalMinutes = WgCompat.Clamp(c.UpdateCheckIntervalMinutes, 1, 1440);

        if (c.PreferredUploadProvider is not ("github" or "gitee"))
        {
            c.PreferredUploadProvider = "github";
        }

        c.SampleRepoOwner = (c.SampleRepoOwner ?? "").Trim();
        c.SampleRepoName = (c.SampleRepoName ?? "").Trim();
        if (string.IsNullOrWhiteSpace(c.SampleRepoOwner)) c.SampleRepoOwner = "AevirtCN";
        if (string.IsNullOrWhiteSpace(c.SampleRepoName)) c.SampleRepoName = "WindGird-Features";
        c.SampleMaxSizeMb = WgCompat.Clamp(c.SampleMaxSizeMb, 1, 200);
        c.GitHubOAuthClientId = (c.GitHubOAuthClientId ?? "").Trim();
        c.GiteeOAuthClientId = (c.GiteeOAuthClientId ?? "").Trim();
        c.GiteeOAuthClientSecret = (c.GiteeOAuthClientSecret ?? "").Trim();

        // V1.2.1 更换发布者证书：老配置里的指纹迁到新证书，避免启动后把自家文件当成陌生发布者。
        var pin = (c.TrustedPublisherThumbprint ?? "").Replace(" ", "").Replace(":", "").ToUpperInvariant();
        if (pin.Length == 0 || pin == WindGird.UI.Services.Security.AuthenticodeTrust.LegacyPublisherThumbprint)
        {
            pin = WindGird.UI.Services.Security.AuthenticodeTrust.DefaultPublisherThumbprint;
        }
        c.TrustedPublisherThumbprint = pin;
        c.GiteeOAuthRedirectUri = string.IsNullOrWhiteSpace(c.GiteeOAuthRedirectUri)
            ? "http://127.0.0.1:18320/oauth/gitee/callback"
            : c.GiteeOAuthRedirectUri.Trim();
    }

    public static string DataDirectory => Dir;
}
