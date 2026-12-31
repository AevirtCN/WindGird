using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using WindGird.UI.Models;
using WindGird.UI.Services;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.MindUp;
using WindGird.UI.Services.Pe;
using WindGird.UI.Services.Protection;
using WindGird.UI.Services.Realtime;
using WindGird.UI.Services.Security;
using WindGird.UI.Services.Sharing;

namespace WindGird.UI.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject
{
    [ObservableProperty]
    private double timeoutSeconds = 60;

    [ObservableProperty]
    private double threshold = 0.90;

    [ObservableProperty]
    private double historyLimit = 200;

    [ObservableProperty]
    private int themeIndex;

    [ObservableProperty]
    private string statusMessage = string.Empty;

    [ObservableProperty]
    private bool hasStatus;

    [ObservableProperty]
    private bool statusIsError;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanTest))]
    [NotifyPropertyChangedFor(nameof(TestingVisibility))]
    private bool isTesting;

    [ObservableProperty]
    private string modelPathText = "未加载";

    [ObservableProperty]
    private string modelStateText = "未加载";

    [ObservableProperty]
    private bool skipTrustedScan;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RealtimeStatusText))]
    private bool realtimeEnabled;

    [ObservableProperty]
    private string realtimeDetailText = "—";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SignerTrustDetailText))]
    private bool trustSignedPublisher;

    /// <summary>
    /// 危险操作验证时切到独立内核桌面（实验项，默认关）。
    /// 默认走同桌面全屏遮罩：能看见、能输入、任何环境都能用。
    /// 这个开关不即时生效：点「保存设置」才落盘，避免误触把验证方式换掉。
    /// </summary>
    [ObservableProperty]
    private bool useIndependentDesktop;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ModelDescription))]
    [NotifyPropertyChangedFor(nameof(ModelAdvice))]
    private int modelIndex;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StrengthDescription))]
    [NotifyPropertyChangedFor(nameof(StrengthAdvice))]
    private int strengthIndex = 1;

    [ObservableProperty]
    private bool liveLogEnabled = true;

    [ObservableProperty]
    private bool archiveScanEnabled = true;

    [ObservableProperty]
    private bool overlayScanEnabled = true;

    [ObservableProperty]
    private bool entropyCheckEnabled = true;

    [ObservableProperty]
    private bool sandboxCheckEnabled = true;

    [ObservableProperty]
    private bool incrementalScanEnabled = true;

    // ================= 样本共享与账户 =================

    [ObservableProperty]
    private bool sampleUploadConsent;

    [ObservableProperty]
    private bool autoUploadSamples;

    [ObservableProperty]
    private int uploadProviderIndex;

    [ObservableProperty]
    private string sampleRepoOwner = "AevirtCN";

    [ObservableProperty]
    private string sampleRepoName = "WindGird-Features";

    [ObservableProperty]
    private double sampleMaxSizeMb = 24;

    [ObservableProperty]
    private bool liquidGlassEnabled = true;

    // ================= 液态玻璃外观滑块（0~100 / 0~32px，拖动实时预览）=================

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(BackgroundOpacityText))]
    private double backgroundOpacity = 75;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FrostIntensityText))]
    private double frostIntensity = 30;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(GlassOpacityText))]
    private double glassOpacity = 65;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(GlassCornerRadiusText))]
    private double glassCornerRadius = 12;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OtherCornerRadiusText))]
    private double otherCornerRadius = 12;

    public string BackgroundOpacityText => $"{BackgroundOpacity:0}%";
    public string FrostIntensityText => $"{FrostIntensity:0}%";
    public string GlassOpacityText => $"{GlassOpacity:0}%";
    public string GlassCornerRadiusText => $"{GlassCornerRadius:0} px";
    public string OtherCornerRadiusText => $"{OtherCornerRadius:0} px";

    private DispatcherQueueTimer? _appearanceSaveTimer;
    private DispatcherQueueTimer? _appearanceApplyTimer;
    private bool _pendingGlassApply;
    private bool _pendingFrostApply;
    private long _frostApplyAfterMs;
    private long _glassApplyAfterMs;

    partial void OnBackgroundOpacityChanged(double value) => OnAppearanceValueChanged(false);
    partial void OnFrostIntensityChanged(double value) => OnAppearanceValueChanged(true);
    partial void OnGlassOpacityChanged(double value) => OnAppearanceValueChanged(false);
    partial void OnGlassCornerRadiusChanged(double value) => OnAppearanceValueChanged(false);
    partial void OnOtherCornerRadiusChanged(double value) => OnAppearanceValueChanged(false);

    /// <summary>
    /// 滑块拖动期间只同步内存配置与数值文本，真正刷新界面交给定时器：
    /// · 磨砂强度会在系统 Acrylic 合成器上重新合成整窗，旧一体机上连续写入会卡死，因此停止拖动约 380ms 后才应用一次；
    /// · 背景/玻璃/圆角最多约每 90ms 合并刷新一次，避免每个像素变动都遍历整棵可视树。
    /// </summary>
    private void OnAppearanceValueChanged(bool frost)
    {
        if (_loading)
        {
            return;
        }

        var c = AppSettings.Current;
        c.BackgroundOpacity = backgroundOpacity;
        c.FrostIntensity = frostIntensity;
        c.GlassOpacity = glassOpacity;
        c.GlassCornerRadius = glassCornerRadius;
        c.OtherCornerRadius = otherCornerRadius;

        var now = Environment.TickCount64;
        if (frost)
        {
            _pendingFrostApply = true;
            _frostApplyAfterMs = now + 380;
        }
        else
        {
            _pendingGlassApply = true;
            _glassApplyAfterMs = now + 70;
        }
        StartAppearanceApplyTimer();

        // 拖动滑块时合并写盘，停止拖动约 450ms 后持久化。
        try
        {
            _appearanceSaveTimer ??= DispatcherQueue.GetForCurrentThread()?.CreateTimer();
            if (_appearanceSaveTimer is null)
            {
                AppSettings.Save();
                return;
            }
            _appearanceSaveTimer.Interval = TimeSpan.FromMilliseconds(450);
            _appearanceSaveTimer.IsRepeating = false;
            _appearanceSaveTimer.Stop();
            _appearanceSaveTimer.Tick -= OnAppearanceSaveTick;
            _appearanceSaveTimer.Tick += OnAppearanceSaveTick;
            _appearanceSaveTimer.Start();
        }
        catch
        {
            try { AppSettings.Save(); } catch { }
        }
    }

    private void StartAppearanceApplyTimer()
    {
        try
        {
            _appearanceApplyTimer ??= DispatcherQueue.GetForCurrentThread()?.CreateTimer();
            if (_appearanceApplyTimer is null)
            {
                FlushAppearance();
                return;
            }
            _appearanceApplyTimer.Interval = TimeSpan.FromMilliseconds(50);
            _appearanceApplyTimer.IsRepeating = true;
            _appearanceApplyTimer.Tick -= OnAppearanceApplyTick;
            _appearanceApplyTimer.Tick += OnAppearanceApplyTick;
            if (!_appearanceApplyTimer.IsRunning)
            {
                _appearanceApplyTimer.Start();
            }
        }
        catch
        {
            FlushAppearance();
        }
    }

    private void OnAppearanceApplyTick(DispatcherQueueTimer sender, object args)
    {
        var now = Environment.TickCount64;
        var appliedGlass = false;
        var appliedFrost = false;

        if (_pendingFrostApply && now >= _frostApplyAfterMs)
        {
            _pendingFrostApply = false;
            appliedFrost = true;
        }
        if (_pendingGlassApply && now >= _glassApplyAfterMs)
        {
            _pendingGlassApply = false;
            appliedGlass = true;
        }

        try
        {
            if (appliedGlass)
            {
                GlassTheme.Apply();
            }
            if (appliedFrost)
            {
                GlassTheme.ApplyFrost();
            }
        }
        catch
        {
            // 忽略单次刷新异常，下一次滑块变动仍会继续
        }

        if (!_pendingFrostApply && !_pendingGlassApply)
        {
            sender.Stop();
        }
    }

    private void FlushAppearance()
    {
        if (_loading) return;
        var glass = _pendingGlassApply;
        var frost = _pendingFrostApply;
        _pendingGlassApply = false;
        _pendingFrostApply = false;
        _appearanceApplyTimer?.Stop();
        try
        {
            if (glass) GlassTheme.Apply();
            if (frost) GlassTheme.ApplyFrost();
        }
        catch { }
    }

    private void OnAppearanceSaveTick(DispatcherQueueTimer sender, object args)
    {
        try { AppSettings.Save(); } catch { }
    }

    [ObservableProperty]
    private bool browserGuardEnabled = true;

    [ObservableProperty]
    private bool webProtectionEnabled = true;

    [ObservableProperty]
    private bool autoInstallEdgeExtension = true;

    [ObservableProperty]
    private bool virtualVramEnabled;

    [ObservableProperty]
    private bool protectionRecordingEnabled;

    // ================= 27H2：弹窗广告拦截与 MindUp =================

    [ObservableProperty]
    private bool popupAdBlockEnabled = true;

    [ObservableProperty]
    private string popupAdBlockStatusText = "—";

    [ObservableProperty]
    private bool mindUpEnabled = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MindUpStrengthDescription))]
    private int mindUpStrengthIndex = 3;

    [ObservableProperty]
    private string mindUpStatusText = "—";

    public IReadOnlyList<string> MindUpStrengthNames { get; } =
        MindUpService.Strengths.Select(s => $"{s.Level} 档 · {s.Name}").ToList();

    public string MindUpStrengthDescription => MindUpService.InfoFor(Math.Clamp(MindUpStrengthIndex + 1, 1, 5)).Description;

    public void RefreshProtectionStatus()
    {
        PopupAdBlockStatusText = PopupAdBlocker.Instance.StatusText;
        MindUpStatusText = MindUpService.Instance.StatusText;
    }

    public string OneSyncStatusText
    {
        get
        {
            var vram = Services.OneSync.VirtualVramService.Instance.StatusText;
            var rec = Services.Recording.ProtectionRecorder.StatusText;
            var edge = Services.Browser.EdgeAutoInstaller.LastStatus;
            return $"Edge：{edge}\n虚拟显存：{vram}\n防护录像：{rec}";
        }
    }

    public void RefreshOneSyncStatus() => OnPropertyChanged(nameof(OneSyncStatusText));

    [ObservableProperty]
    private bool startWithWindows = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UpdateModeDescription))]
    private int updateModeIndex;

    public string UpdateModeDescription => UpdateModeIndex switch
    {
        0 => "默认：启动后每 5 分钟自动检查、自动下载，校验 WindGird 发布证书签名后自动静默安装并重启（如出现 UAC 请选择“是”）。",
        1 => "启动后每 5 分钟自动检查并在后台下载，校验签名通过后弹窗提示；只有你点击“立即安装”才会安装并重启。",
        _ => "关闭自动更新：不会自动检查、下载或安装。仍可在本页点击“检查更新”手动安装。"
    };

    [ObservableProperty]
    private bool avoidClassIslandOverlap = true;

    private bool _loading;

    public IReadOnlyList<string> ModelNames { get; } = ModelCatalog.Models.Select(m => m.Name).ToList();

    public IReadOnlyList<string> StrengthNames { get; } = new[]
    {
        ModelCatalog.GetStrength(InferenceStrength.Fast).Name,
        ModelCatalog.GetStrength(InferenceStrength.Balanced).Name,
        ModelCatalog.GetStrength(InferenceStrength.Deep).Name
    };

    public string ModelDescription => ModelCatalog.Models[Math.Clamp(ModelIndex, 0, ModelCatalog.Models.Count - 1)].Description;
    public string ModelAdvice => ModelCatalog.Models[Math.Clamp(ModelIndex, 0, ModelCatalog.Models.Count - 1)].Advice;

    public string StrengthDescription
    {
        get
        {
            var opt = ModelCatalog.GetStrength((InferenceStrength)Math.Clamp(StrengthIndex, 0, 2));
            return $"{opt.Tagline}：{opt.Description}";
        }
    }

    public string StrengthAdvice => ModelCatalog.GetStrength((InferenceStrength)Math.Clamp(StrengthIndex, 0, 2)).Advice;

    partial void OnModelIndexChanged(int value)
    {
        if (_loading)
        {
            return;
        }

        // 切换模型时同步给出该模型推荐阈值，避免旧阈值套新模型
        Threshold = ModelCatalog.Models[Math.Clamp(value, 0, ModelCatalog.Models.Count - 1)].DefaultThreshold;
    }

    /// <summary>
    /// 验证窗口当前用的是哪种模式。这里读的是**已保存**的设置，
    /// 而不是页面上开关的临时状态——否则文案会和实际行为对不上。
    /// </summary>
    public string GateModeText => AppSettings.Current.UseIndependentDesktop
        ? "当前生效：独立内核桌面（实验）。隔离更强，但远程桌面 / 截屏软件看不到另一个桌面，可能出现“屏幕卡住”的观感；连续 45 秒收不到键盘鼠标会自动降级为遮罩模式。"
        : "当前生效：同桌面全屏遮罩（推荐）。在本桌面之上盖一层全屏验证窗口，键鼠只进验证窗口，远程和截屏都能正常看到画面。";

    /// <summary>资源管理器右键菜单是否已挂上（每次重读注册表，不缓存）。</summary>
    public bool ShellMenuRegistered => ShellIntegration.IsRegistered;

    public string ShellMenuButtonText => ShellMenuRegistered ? "从右键菜单移除" : "加入右键菜单";

    /// <summary>挂上 / 移除资源管理器右键菜单，立刻生效，不需要管理员。</summary>
    public void ToggleShellMenu()
    {
        try
        {
            if (ShellMenuRegistered)
            {
                ShellIntegration.Unregister();
                ShowStatus("已从资源管理器右键菜单移除。", false);
            }
            else
            {
                ShellIntegration.Register();
                ShowStatus("已加入右键菜单：任意文件或文件夹上右键会出现“用 WindGird 扫描”。", false);
            }
        }
        catch (Exception ex)
        {
            ShowStatus($"右键菜单操作失败：{ex.Message}", true);
        }
        finally
        {
            OnPropertyChanged(nameof(ShellMenuRegistered));
            OnPropertyChanged(nameof(ShellMenuButtonText));
        }
    }

    [ObservableProperty]
    private string signerTrustDetailText = "—";

    [ObservableProperty]
    private string vaultSummaryText = "—";

    [ObservableProperty]
    private string auditTailText = "（暂无审计记录）";

    [ObservableProperty]
    private string serviceHintText = "守护服务：未安装（可选，需管理员执行 tools\\install-service.ps1）";

    public bool CanTest => !IsTesting;

    /// <summary>实时防护状态一句话描述（绑到设置页）。</summary>
    public string RealtimeStatusText
    {
        get
        {
            var guard = RealtimeGuard.Instance;
            if (!RealtimeEnabled)
            {
                return "已关闭";
            }

            return guard.IsRunning
                ? $"运行中 · 监听 {guard.Roots.Count} 个目录"
                : "已开启，但未能挂上任何目录";
        }
    }

    public Visibility TestingVisibility => IsTesting ? Visibility.Visible : Visibility.Collapsed;

    public string FeatureDimText => $"{FeatureVectorizer.FeatureDim} 维";

    public string DataDirectoryText => AppSettings.DataDirectory;

    public SettingsViewModel()
    {
        Load();
        RefreshModelInfo();
    }

    public void Load()
    {
        _loading = true;
        try
        {
            var c = AppSettings.Current;
            TimeoutSeconds = c.TimeoutSeconds;
            Threshold = c.MaliciousThreshold;
            HistoryLimit = c.HistoryLimit;
            SkipTrustedScan = c.SkipTrustedScan;
            RealtimeEnabled = c.RealtimeProtection;
            TrustSignedPublisher = c.TrustSignedPublisher;
            UseIndependentDesktop = c.UseIndependentDesktop;
            ModelIndex = ModelCatalog.IndexOf(c.ModelId);
            StrengthIndex = Math.Clamp(c.InferenceStrength, 0, 2);
            LiveLogEnabled = c.LiveLogEnabled;
            ArchiveScanEnabled = c.ArchiveScanEnabled;
            OverlayScanEnabled = c.OverlayScanEnabled;
            EntropyCheckEnabled = c.EntropyCheckEnabled;
            SandboxCheckEnabled = c.SandboxCheckEnabled;
            IncrementalScanEnabled = c.IncrementalScanEnabled;
            SampleUploadConsent = c.SampleUploadConsent;
            AutoUploadSamples = c.AutoUploadSamples;
            UploadProviderIndex = string.Equals(c.PreferredUploadProvider, "gitee", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            SampleRepoOwner = c.SampleRepoOwner;
            SampleRepoName = c.SampleRepoName;
            SampleMaxSizeMb = c.SampleMaxSizeMb;
            LiquidGlassEnabled = c.LiquidGlassEnabled;
            BackgroundOpacity = c.BackgroundOpacity;
            FrostIntensity = c.FrostIntensity;
            GlassOpacity = c.GlassOpacity;
            GlassCornerRadius = c.GlassCornerRadius;
            OtherCornerRadius = c.OtherCornerRadius;
            BrowserGuardEnabled = c.BrowserDownloadGuardEnabled;
            WebProtectionEnabled = c.WebProtectionEnabled;
            AutoInstallEdgeExtension = c.AutoInstallEdgeExtension;
            VirtualVramEnabled = c.VirtualVramEnabled;
            ProtectionRecordingEnabled = c.ProtectionRecordingEnabled;
            PopupAdBlockEnabled = c.PopupAdBlockEnabled;
            MindUpEnabled = c.MindUpEnabled;
            MindUpStrengthIndex = Math.Clamp(c.MindUpStrength, 1, 5) - 1;
            StartWithWindows = c.StartWithWindows;
            AvoidClassIslandOverlap = c.AvoidClassIslandOverlap;
            UpdateModeIndex = string.Equals(c.UpdateMode, "prompt", StringComparison.OrdinalIgnoreCase)
                ? 1
                : string.Equals(c.UpdateMode, "off", StringComparison.OrdinalIgnoreCase) ? 2 : 0;
        }
        finally
        {
            _loading = false;
        }

        RefreshRealtimeDetail();
        RefreshSignerTrustDetail();
        RefreshProtectionStatus();
        ThemeIndex = AppSettings.Current.Theme switch
        {
            "Light" => 1,
            "Dark" => 2,
            _ => 0
        };
        RefreshModelInfo();
    }

    /// <summary>实时防护的运行细节（目录数、已扫、已隔离、最近一条事件）。</summary>
    public void RefreshRealtimeDetail()
    {
        var guard = RealtimeGuard.Instance;
        RealtimeDetailText = guard.IsRunning
            ? $"目录 {guard.Roots.Count} 个 · 已判定 {guard.ScannedCount} 个 · 已隔离 {guard.QuarantinedCount} 个\n最近：{guard.LastEventText}"
            : $"未运行\n最近：{guard.LastEventText}";

        OnPropertyChanged(nameof(RealtimeStatusText));
    }

    /// <summary>发布者签名信任的明细：证书主体、指纹、有效期、累计判定数。</summary>
    public void RefreshSignerTrustDetail()
    {
        var pin = AppSettings.Current.TrustedPublisherThumbprint;
        var lines = new List<string>
        {
            $"{AuthenticodeTrust.DescribeTrust(pin)}",
            $"状态：{(TrustSignedPublisher ? "已开启（本程序与微软签名文件跳过模型判定）" : "已关闭（所有文件都走模型）")}",
            $"累计：放行 {AuthenticodeTrust.TrustedHits} 次（本程序） · 微软签名 {AuthenticodeTrust.MicrosoftHits} 次 · 他人签名 {AuthenticodeTrust.ForeignSigners} 次 · 无签名/已损坏 {AuthenticodeTrust.UnsignedOrBroken} 次",
            "校验方式：WinVerifyTrust 验内嵌签名 / 目录签名（.cat）；仅放行钉死指纹的本程序签名，以及证书链可信且 O=Microsoft Corporation 的微软签名。"
        };

        var self = Path.Combine(AppContext.BaseDirectory, "WindGird.dll");
        var described = AuthenticodeTrust.Describe(self, pin);
        if (described.Signed)
        {
            lines.Add($"本程序自身：{(described.Pinned ? "签名有效且指纹匹配" : "签名有效但指纹不匹配")}");
        }

        SignerTrustDetailText = string.Join("\n", lines);
    }

    /// <summary>把开关与指纹落到设置里，立即生效（无需重启）。</summary>
    public void ApplySignerTrust()
    {
        AppSettings.Current.TrustSignedPublisher = TrustSignedPublisher;
        AppSettings.Save();
        RefreshSignerTrustDetail();
    }

    /// <summary>把开关落到引擎上：开则挂目录，关则全部摘掉。</summary>
    public void ApplyRealtime()
    {
        AppSettings.Current.RealtimeProtection = RealtimeEnabled;
        AppSettings.Save();

        var guard = RealtimeGuard.Instance;
        if (RealtimeEnabled && !guard.IsRunning)
        {
            guard.Start();
        }
        else if (!RealtimeEnabled && guard.IsRunning)
        {
            guard.Stop();
        }

        RefreshRealtimeDetail();
    }

    public void RefreshModelInfo()
    {
        var chosen = ModelCatalog.Models[Math.Clamp(ModelIndex, 0, ModelCatalog.Models.Count - 1)];
        var path = LocalScanner.ResolveModelPath(chosen.FileName);
        ModelPathText = path ?? "未找到（请检查程序目录 Assets）";

        if (LocalScanner.Instance.IsLoaded &&
            string.Equals(LocalScanner.Instance.ActiveModelFileName, chosen.FileName, StringComparison.OrdinalIgnoreCase))
        {
            ModelStateText = $"已加载（{LocalScanner.Instance.ActiveThreads} 线程）";
        }
        else
        {
            ModelStateText = path is null ? "缺失" : "待加载（首次扫描时载入）";
        }
    }

    public bool Save()
    {
        var c = AppSettings.Current;
        var oldModelId = c.ModelId;
        var chosenModel = ModelCatalog.Models[Math.Clamp(ModelIndex, 0, ModelCatalog.Models.Count - 1)];
        var modelChanged = !string.Equals(oldModelId, chosenModel.Id, StringComparison.OrdinalIgnoreCase);

        c.TimeoutSeconds = (int)Math.Round(TimeoutSeconds);
        c.MaliciousThreshold = modelChanged
            ? chosenModel.DefaultThreshold
            : Math.Round(Threshold, 6);
        c.HistoryLimit = (int)Math.Round(HistoryLimit);
        c.SkipTrustedScan = SkipTrustedScan;
        c.RealtimeProtection = RealtimeEnabled;
        c.TrustSignedPublisher = TrustSignedPublisher;
        c.UseIndependentDesktop = UseIndependentDesktop;
        c.ModelId = chosenModel.Id;
        c.InferenceStrength = Math.Clamp(StrengthIndex, 0, 2);
        c.LiveLogEnabled = LiveLogEnabled;
        c.ArchiveScanEnabled = ArchiveScanEnabled;
        c.OverlayScanEnabled = OverlayScanEnabled;
        c.EntropyCheckEnabled = EntropyCheckEnabled;
        c.SandboxCheckEnabled = SandboxCheckEnabled;
        c.IncrementalScanEnabled = IncrementalScanEnabled;
        c.SampleUploadConsent = SampleUploadConsent;
        c.AutoUploadSamples = AutoUploadSamples && SampleUploadConsent;
        c.PreferredUploadProvider = UploadProviderIndex == 1 ? "gitee" : "github";
        c.SampleRepoOwner = BuiltinOAuthConfig.SampleRepoOwner;
        c.SampleRepoName = BuiltinOAuthConfig.SampleRepoName;
        c.SampleMaxSizeMb = (int)Math.Round(double.IsNaN(SampleMaxSizeMb) ? 24 : SampleMaxSizeMb);
        c.LiquidGlassEnabled = LiquidGlassEnabled;
        FlushAppearance();
        c.BackgroundOpacity = BackgroundOpacity;
        c.FrostIntensity = FrostIntensity;
        c.GlassOpacity = GlassOpacity;
        c.GlassCornerRadius = GlassCornerRadius;
        c.OtherCornerRadius = OtherCornerRadius;
        c.BrowserDownloadGuardEnabled = BrowserGuardEnabled;
        c.PopupAdBlockEnabled = PopupAdBlockEnabled;
        c.MindUpEnabled = MindUpEnabled;
        c.MindUpStrength = Math.Clamp(MindUpStrengthIndex + 1, 1, 5);
        c.WebProtectionEnabled = WebProtectionEnabled;
        c.AutoInstallEdgeExtension = AutoInstallEdgeExtension;
        c.VirtualVramEnabled = VirtualVramEnabled;
        c.ProtectionRecordingEnabled = ProtectionRecordingEnabled;
        c.AvoidClassIslandOverlap = AvoidClassIslandOverlap;
        c.StartWithWindows = StartWithWindows;
        c.UpdateMode = UpdateModeIndex switch
        {
            1 => "prompt",
            2 => "off",
            _ => "auto"
        };
        c.AutoCheckUpdates = c.UpdateMode != "off";
        c.Theme = ThemeIndex switch
        {
            1 => "Light",
            2 => "Dark",
            _ => "System"
        };

        AppSettings.Save();
        TimeoutSeconds = c.TimeoutSeconds;
        Threshold = c.MaliciousThreshold;
        HistoryLimit = c.HistoryLimit;
        SampleRepoOwner = c.SampleRepoOwner;
        SampleRepoName = c.SampleRepoName;
        SampleMaxSizeMb = c.SampleMaxSizeMb;
        AutoUploadSamples = c.AutoUploadSamples;

        ApplyRealtime();
        ApplySignerTrust();

        // 浏览器下载防护即时启停
        if (c.BrowserDownloadGuardEnabled) Services.Browser.BrowserDownloadGuard.Instance.Start();
        else Services.Browser.BrowserDownloadGuard.Instance.Stop();

        // 27H2：MindUp 学习强度与弹窗广告拦截即时生效
        MindUpService.Instance.Reload();
        PopupAdBlocker.Instance.ApplyEnabled(c.PopupAdBlockEnabled);
        RefreshProtectionStatus();

        // V1.5.0 OneSync 组件即时启停
        if (c.VirtualVramEnabled) Services.OneSync.VirtualVramService.Instance.Start();
        else Services.OneSync.VirtualVramService.Instance.Stop();
        if (c.ProtectionRecordingEnabled) Services.Recording.ProtectionRecorder.Start();
        else Services.Recording.ProtectionRecorder.Stop();
        RefreshOneSyncStatus();

        try { StartupRegistration.Apply(c.StartWithWindows); }
        catch (Exception ex) { ShowStatus($"开机自启设置失败：{ex.Message}", true); }

        RefreshModelInfo();
        OnPropertyChanged(nameof(GateModeText));

        ShowStatus("设置已保存。模型、推理强度、日志、阈值、实时防护、样本共享与验证窗口模式立即生效；主题与结论配色需要重启应用。", false);
        return true;
    }

    public void ResetDefaults()
    {
        AppSettings.Reset();
        Load();
        ShowStatus("已恢复默认设置（阈值 0.90）。", false);
    }

    /// <summary>自检：用系统自带的 notepad.exe 跑一遍完整链路，验证模型与特征提取是否正常。</summary>
    public async Task RunSelfTestAsync()
    {
        IsTesting = true;
        ShowStatus("正在用 notepad.exe 跑一遍完整推理链路…", false);

        try
        {
            var sample = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");

            if (!File.Exists(sample))
            {
                ShowStatus("找不到 C:\\Windows\\System32\\notepad.exe，无法自检。", true);
                return;
            }

            var chosen = ModelCatalog.Models[Math.Clamp(ModelIndex, 0, ModelCatalog.Models.Count - 1)];
            var expectedThreshold = chosen.DefaultThreshold;
            var outcome = await Task.Run(() =>
            {
                LocalScanner.Instance.Configure(chosen.FileName, Math.Max(1, Environment.ProcessorCount / 2));
                return LocalScanner.Instance.ScanBytes(File.ReadAllBytes(sample), expectedThreshold);
            });

            var verdict = outcome.IsMalicious ? "恶意" : "安全";
            var ok = !outcome.IsMalicious;

            ShowStatus(
                $"自检完成：notepad.exe → {verdict}（score {outcome.Score:0.000000}，{outcome.FeatureDim} 维，SHA-256 {outcome.Sha256[..16]}…）。"
                + (ok ? "" : "系统文件被判为恶意，说明特征或模型不匹配，请检查部署。"),
                !ok);

            RefreshModelInfo();
        }
        catch (Exception ex)
        {
            ShowStatus($"自检失败：{ex.Message}", true);
        }
        finally
        {
            IsTesting = false;
        }
    }

    /// <summary>刷新隔离区 / 信任区 / 审计日志的概览信息。</summary>
    public void RefreshSecurityInfo()
    {
        try
        {
            var quarantineCount = QuarantineStore.Entries.Count;
            var quarantineBytes = QuarantineStore.TotalBytes;
            var trustCount = TrustStore.Entries.Count;

            VaultSummaryText = quarantineCount == 0
                ? $"隔离区：空　·　信任区：{trustCount} 条"
                : $"隔离区：{quarantineCount} 个 / {HistoryEntry.FormatSize(quarantineBytes)}　·　信任区：{trustCount} 条";

            var tail = AuditLog.Tail(12);
            AuditTailText = tail.Count == 0
                ? "（暂无审计记录）"
                : string.Join(Environment.NewLine, tail);

            ServiceHintText = DetectServiceHint();
        }
        catch (Exception ex)
        {
            VaultSummaryText = "读取失败：" + ex.Message;
        }
    }

    private static string DetectServiceHint()
    {
        try
        {
            var exe = Path.Combine(AppContext.BaseDirectory, "..", "Service", "WindGird.Service.exe");
            var installed = File.Exists(Path.GetFullPath(exe));
            return installed
                ? "守护服务：已随包提供（以管理员执行 install 子命令即可注册为 LocalSystem 常驻）"
                : "守护服务：未随包提供（可选，见 README 的“守护服务”章节）";
        }
        catch
        {
            return "守护服务：状态未知";
        }
    }

    public void ShowStatusForError(string message) => ShowStatus(message, true);

    public void ShowStatusInfo(string message) => ShowStatus(message, false);

    private void ShowStatus(string message, bool isError)
    {
        StatusMessage = message;
        StatusIsError = isError;
        HasStatus = true;
    }
}

