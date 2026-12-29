using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using WindGird.UI.Models;
using WindGird.UI.Services;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.Sharing;
using WindGird.UI.Services.Wpf;

namespace WindGird.UI.ViewModels;

public sealed partial class ScanViewModel : ObservableObject
{
    /// <summary>
    /// 全局唯一扫描视图模型：切换到设置/其他页面再回来时，扫描进度、结果、日志与正在运行的任务都不会丢。
    /// 首次访问发生在 UI 线程（ScanPage 构造），DispatcherQueue 绑定到界面线程。
    /// </summary>
    public static ScanViewModel Shared { get; } = new();

    private readonly DispatcherQueue _dispatcher;
    private CancellationTokenSource? _cts;
    private Task? _runningTask;
    private bool _suppressPersist;

    // V1.2.2 扫描 UI 合并队列：引擎线程只入队，UI 线程按帧批量消费，
    // 避免每个文件一条日志/进度回调直接淹没 DispatcherQueue 导致窗口“无响应”。
    private readonly ConcurrentQueue<LogItem> _pendingLogs = new();
    private readonly ConcurrentQueue<ScanFinding> _pendingFindings = new();
    private ScanProgress? _latestProgress;
    private int _pumpQueued;
    private int _scanTotalFiles;
    private bool _scanFluidFinalized;

    public ObservableCollection<FindingItem> Findings { get; } = [];
    public ObservableCollection<LogItem> Logs { get; } = [];
    public ObservableCollection<DriveItem> Drives { get; } = [];
    public ObservableCollection<string> CustomPaths { get; } = [];

    public IReadOnlyList<string> ModelNames { get; } = ModelCatalog.Models.Select(m => m.Name).ToList();
    public IReadOnlyList<string> StrengthNames { get; } = new[]
    {
        ModelCatalog.GetStrength(InferenceStrength.Fast).Name,
        ModelCatalog.GetStrength(InferenceStrength.Balanced).Name,
        ModelCatalog.GetStrength(InferenceStrength.Deep).Name
    };

    // ===== 扫描模式 =====
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SmartModeVisibility))]
    [NotifyPropertyChangedFor(nameof(FullDiskModeVisibility))]
    [NotifyPropertyChangedFor(nameof(PartitionModeVisibility))]
    [NotifyPropertyChangedFor(nameof(CustomModeVisibility))]
    [NotifyPropertyChangedFor(nameof(ModeDescription))]
    private int modeIndex;

    public string ModeDescription => ModeIndex switch
    {
        0 => "智能扫描：递归扫描系统关键目录、启动项、桌面与下载目录，覆盖最常被投毒的位置，日常首选。",
        1 => "全盘扫描：枚举所有本地磁盘分区的全部可访问目录，最彻底，耗时也最长。",
        2 => "分区扫描：只扫描你勾选的一个或多个磁盘分区。",
        _ => "自定义扫描：选择或拖入任意文件 / 文件夹，只分析你指定的目标。"
    };

    public string SmartRootsSummary
    {
        get
        {
            var roots = ScanEngine.GetSmartRoots();
            return string.Join("  ·  ", roots.Where(r => r.Exists).Select(r => r.Label));
        }
    }

    public string SmartRootsNote
    {
        get
        {
            var roots = ScanEngine.GetSmartRoots();
            var count = roots.Count(r => r.Exists);
            return $"将递归扫描以上 {count} 个目录中的 PE、图片 / PDF / Office 文档与压缩包（缺失的目录自动跳过）。";
        }
    }

    public string FullDiskSummary
    {
        get
        {
            var drives = ScanEngine.GetDrives();
            if (drives.Count == 0)
            {
                return "未检测到可扫描的磁盘分区。";
            }

            var names = string.Join("  ·  ", drives.Select(d =>
            {
                try { return d.RootDirectory.FullName; }
                catch { return "?"; }
            }));
            return $"将扫描 {names} 全部分区的所有可访问目录。回收站、System Volume Information 与 WinSxS 组件存储会被自动跳过，避免重复扫描系统副本。";
        }
    }

    public Visibility SmartModeVisibility => ModeIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility FullDiskModeVisibility => ModeIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility PartitionModeVisibility => ModeIndex == 2 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility CustomModeVisibility => ModeIndex == 3 ? Visibility.Visible : Visibility.Collapsed;

    // ===== 模型 / 推理强度 =====
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ModelDescription))]
    [NotifyPropertyChangedFor(nameof(ModelAdvice))]
    private int modelIndex;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StrengthDescription))]
    [NotifyPropertyChangedFor(nameof(StrengthAdvice))]
    private int strengthIndex = 1;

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

    // ===== 自定义扫描路径 =====
    [ObservableProperty]
    private string customSummaryText = "尚未选择文件或文件夹";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CustomClearVisibility))]
    private bool hasCustomPaths;

    public Visibility CustomClearVisibility => HasCustomPaths ? Visibility.Visible : Visibility.Collapsed;

    // ===== 分区 =====
    public string SelectedDrivesText
    {
        get
        {
            var n = Drives.Count(d => d.IsChecked);
            return n == 0 ? "尚未勾选分区" : $"已勾选 {n} 个分区";
        }
    }

    // ===== 扫描状态 =====
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    [NotifyPropertyChangedFor(nameof(ShowProgressVisibility))]
    [NotifyPropertyChangedFor(nameof(IdleHintVisibility))]
    [NotifyPropertyChangedFor(nameof(ScanningEmptyVisibility))]
    [NotifyPropertyChangedFor(nameof(ScanButtonText))]
    private bool isScanning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowProgressVisibility))]
    [NotifyPropertyChangedFor(nameof(IdleHintVisibility))]
    [NotifyPropertyChangedFor(nameof(CleanResultVisibility))]
    private bool hasFinished;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CleanResultVisibility))]
    [NotifyPropertyChangedFor(nameof(ScanningEmptyVisibility))]
    private bool hasFindings;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ProgressPercentText))]
    private double progressPercent;

    public string ProgressPercentText => $"{Math.Clamp(ProgressPercent, 0, 100):0}%";

    [ObservableProperty]
    private bool isProgressIndeterminate = true;

    [ObservableProperty]
    private string progressStage = "等待开始";

    [ObservableProperty]
    private string currentFileText = string.Empty;

    [ObservableProperty]
    private string scannedCountText = "0";

    [ObservableProperty]
    private string threatCountText = "0";

    [ObservableProperty]
    private string suspiciousCountText = "0";

    [ObservableProperty]
    private string elapsedText = "00:00";

    [ObservableProperty]
    private string speedText = string.Empty;

    [ObservableProperty]
    private string statusText = "选择扫描模式后开始扫描，全部计算都在本机完成。";

    [ObservableProperty]
    private Brush statusBrush = VerdictPalette.Neutral;

    [ObservableProperty]
    private bool hasError;

    [ObservableProperty]
    private string errorMessage = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SummaryVisibility))]
    private bool isSummaryVisible;

    [ObservableProperty]
    private string summaryTitle = string.Empty;

    [ObservableProperty]
    private string summaryDetail = string.Empty;

    [ObservableProperty]
    private Brush summaryBrush = VerdictPalette.Clean;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DetailVisibility))]
    private FindingItem? selectedFinding;

    // ===== 模型状态 =====
    [ObservableProperty]
    private string modelStatusText = "正在加载模型…";

    [ObservableProperty]
    private Brush modelStatusBrush = VerdictPalette.Neutral;

    // ===== 日志 =====
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(LogVisibility))]
    [NotifyPropertyChangedFor(nameof(LogCollapsedVisibility))]
    [NotifyPropertyChangedFor(nameof(LogToggleText))]
    private bool logEnabled = true;

    [ObservableProperty]
    private string logCountText = "0 条";

    public bool IsIdle => !IsScanning;
    public Visibility ShowProgressVisibility => IsScanning || HasFinished ? Visibility.Visible : Visibility.Collapsed;
    public Visibility IdleHintVisibility => !IsScanning && !HasFinished && !HasFindings && !HasError ? Visibility.Visible : Visibility.Collapsed;
    public Visibility CleanResultVisibility => HasFinished && !IsScanning && !HasFindings && !HasError ? Visibility.Visible : Visibility.Collapsed;
    public Visibility ScanningEmptyVisibility => IsScanning && !HasFindings ? Visibility.Visible : Visibility.Collapsed;
    public Visibility DetailVisibility => SelectedFinding is not null ? Visibility.Visible : Visibility.Collapsed;
    public Visibility SummaryVisibility => IsSummaryVisible ? Visibility.Visible : Visibility.Collapsed;
    public Visibility LogVisibility => LogEnabled ? Visibility.Visible : Visibility.Collapsed;
    public Visibility LogCollapsedVisibility => LogEnabled ? Visibility.Collapsed : Visibility.Visible;
    public string LogToggleText => LogEnabled ? "隐藏日志" : "显示日志";
    public string ScanButtonText => IsScanning ? "停止扫描" : "开始扫描";
    public bool ScanButtonEnabled => IsScanning || !HasError || true;

    public ScanViewModel()
    {
        _dispatcher = DispatcherQueue.GetForCurrentThread();
        LoadFromSettings();
        RefreshDrives();
        UpdateCustomSummary();
    }

    public void LoadFromSettings()
    {
        _suppressPersist = true;
        try
        {
            ModelIndex = ModelCatalog.IndexOf(AppSettings.Current.ModelId);
            StrengthIndex = Math.Clamp(AppSettings.Current.InferenceStrength, 0, 2);
            LogEnabled = AppSettings.Current.LiveLogEnabled;
        }
        finally
        {
            _suppressPersist = false;
        }
    }

    partial void OnModelIndexChanged(int value)
    {
        if (_suppressPersist)
        {
            return;
        }

        PersistSelection(resetThreshold: true);
        _ = RefreshModelStatusAsync();
    }

    partial void OnStrengthIndexChanged(int value)
    {
        if (_suppressPersist)
        {
            return;
        }

        PersistSelection(resetThreshold: false);
    }

    partial void OnLogEnabledChanged(bool value)
    {
        if (_suppressPersist)
        {
            return;
        }

        AppSettings.Current.LiveLogEnabled = value;
        AppSettings.Save();
    }

    private void PersistSelection(bool resetThreshold)
    {
        var c = AppSettings.Current;
        var model = ModelCatalog.Models[Math.Clamp(ModelIndex, 0, ModelCatalog.Models.Count - 1)];
        var changed = !string.Equals(c.ModelId, model.Id, StringComparison.OrdinalIgnoreCase);
        c.ModelId = model.Id;
        c.InferenceStrength = Math.Clamp(StrengthIndex, 0, 2);
        if (resetThreshold && changed)
        {
            c.MaliciousThreshold = model.DefaultThreshold;
        }

        AppSettings.Save();
    }

    // ===== 模型状态 =====
    public async Task RefreshModelStatusAsync()
    {
        ModelStatusText = "加载中…";
        ModelStatusBrush = VerdictPalette.Neutral;

        try
        {
            var model = ModelCatalog.Models[Math.Clamp(ModelIndex, 0, ModelCatalog.Models.Count - 1)];
            var strength = ModelCatalog.GetStrength((InferenceStrength)Math.Clamp(StrengthIndex, 0, 2));
            var intra = strength.Workers <= 1 ? Math.Max(1, Environment.ProcessorCount / 2) : 1;
            await Task.Run(() => LocalScanner.Instance.Configure(model.FileName, intra));
            ModelStatusText = "就绪";
            ModelStatusBrush = VerdictPalette.Clean;
        }
        catch (Exception ex)
        {
            ModelStatusText = "模型未就绪";
            ModelStatusBrush = VerdictPalette.Malicious;
            ReportError($"模型加载失败：{ex.Message}");
        }
    }

    // ===== 模式 / 模型选择 =====
    public void SelectMode(int index)
    {
        if (IsScanning)
        {
            return;
        }

        ModeIndex = Math.Clamp(index, 0, 3);
    }

    public void SelectModel(int index)
    {
        if (IsScanning)
        {
            return;
        }

        ModelIndex = Math.Clamp(index, 0, ModelCatalog.Models.Count - 1);
    }

    public void SelectStrength(int index)
    {
        if (IsScanning)
        {
            return;
        }

        StrengthIndex = Math.Clamp(index, 0, 2);
    }

    public void ToggleLiveLog() => LogEnabled = !LogEnabled;

    // ===== 分区 =====
    public void RefreshDrives()
    {
        var prevChecked = Drives.Where(d => d.IsChecked).Select(d => d.Root).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Drives.Clear();

        foreach (var d in ScanEngine.GetDrives())
        {
            string label;
            string sizeText;
            string freeText;
            try
            {
                label = string.IsNullOrWhiteSpace(d.VolumeLabel)
                    ? (d.DriveType == DriveType.Removable ? "可移动磁盘" : "本地磁盘")
                    : d.VolumeLabel;
                sizeText = HistoryEntry.FormatSize(d.TotalSize);
                freeText = HistoryEntry.FormatSize(d.AvailableFreeSpace);
            }
            catch
            {
                label = "磁盘";
                sizeText = "—";
                freeText = "—";
            }

            var item = new DriveItem
            {
                Root = d.RootDirectory.FullName,
                Label = label,
                SizeText = sizeText,
                FreeText = freeText,
                IsChecked = prevChecked.Contains(d.RootDirectory.FullName),
                Glyph = d.DriveType == DriveType.Removable ? "\uEDA2" : "\uE7F4"
            };
            item.PropertyChanged += Drive_PropertyChanged;
            Drives.Add(item);
        }

        OnPropertyChanged(nameof(SelectedDrivesText));
    }

    private void Drive_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(DriveItem.IsChecked))
        {
            OnPropertyChanged(nameof(SelectedDrivesText));
        }
    }

    public void SetAllDrives(bool value)
    {
        foreach (var d in Drives)
        {
            d.IsChecked = value;
        }
    }

    // ===== 自定义路径 =====
    public void AddCustomPaths(IEnumerable<string> paths)
    {
        if (IsScanning)
        {
            return;
        }

        foreach (var p in paths)
        {
            if (string.IsNullOrWhiteSpace(p))
            {
                continue;
            }

            string full;
            try
            {
                full = Path.GetFullPath(p);
            }
            catch
            {
                full = p;
            }

            if (CustomPaths.Any(x => string.Equals(x, full, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            CustomPaths.Add(full);
        }

        UpdateCustomSummary();
    }

    public void ClearCustomPaths()
    {
        if (IsScanning)
        {
            return;
        }

        CustomPaths.Clear();
        UpdateCustomSummary();
    }

    private void UpdateCustomSummary()
    {
        if (CustomPaths.Count == 0)
        {
            CustomSummaryText = "尚未选择文件或文件夹";
            HasCustomPaths = false;
            return;
        }

        var lines = CustomPaths.Take(6)
            .Select(p => (Directory.Exists(p) ? "文件夹  " : "文件    ") + p)
            .ToList();
        if (CustomPaths.Count > 6)
        {
            lines.Add($"… 以及另外 {CustomPaths.Count - 6} 项");
        }

        CustomSummaryText = string.Join("\n", lines);
        HasCustomPaths = true;
    }

    // ===== 扫描 =====
    private ScanRequest? BuildRequest(out string error)
    {
        error = string.Empty;
        var c = AppSettings.Current;
        var strength = ModelCatalog.GetStrength((InferenceStrength)Math.Clamp(StrengthIndex, 0, 2));
        var model = ModelCatalog.Models[Math.Clamp(ModelIndex, 0, ModelCatalog.Models.Count - 1)];
        var mode = (ScanMode)Math.Clamp(ModeIndex, 0, 3);

        var custom = new List<string>();
        var drives = new List<string>();

        switch (mode)
        {
            case ScanMode.Partition:
                drives = Drives.Where(d => d.IsChecked).Select(d => d.Root).ToList();
                if (drives.Count == 0)
                {
                    error = "分区扫描需要至少勾选一个磁盘分区。";
                    return null;
                }

                break;

            case ScanMode.Custom:
                custom = CustomPaths.ToList();
                if (custom.Count == 0)
                {
                    error = "自定义扫描请先选择或拖入要扫描的文件 / 文件夹。";
                    return null;
                }

                if (!custom.Any(p => File.Exists(p) || Directory.Exists(p)))
                {
                    error = "所选路径已不存在，请重新选择。";
                    return null;
                }

                break;

            case ScanMode.FullDisk:
                if (ScanEngine.GetDrives().Count == 0)
                {
                    error = "没有检测到可扫描的磁盘分区。";
                    return null;
                }

                break;
        }

        var allFiles = mode == ScanMode.Custom && custom.Count > 0 && custom.All(File.Exists);

        return new ScanRequest
        {
            Mode = mode,
            CustomPaths = custom,
            Drives = drives,
            ModelId = model.Id,
            Strength = strength.Level,
            Threshold = c.MaliciousThreshold,
            EnableOverlay = c.OverlayScanEnabled && strength.AllowDepthChecks,
            EnableEntropy = c.EntropyCheckEnabled,
            EnableArchive = c.ArchiveScanEnabled && strength.AllowDepthChecks,
            EnableSandbox = c.SandboxCheckEnabled && strength.AllowDepthChecks,
            EnableCache = c.IncrementalScanEnabled,
            SandboxTimeoutMs = Math.Max(2, c.SandboxTimeoutSeconds) * 1000,
            ShowClean = allFiles
        };
    }

    public async Task StartAsync()
    {
        if (IsScanning)
        {
            return;
        }

        var req = BuildRequest(out var error);
        if (req is null)
        {
            ReportError(error);
            return;
        }

        if (_runningTask is not null)
        {
            try
            {
                await _runningTask;
            }
            catch
            {
                // 上一次任务异常已处理
            }
        }

        _runningTask = RunRequestAsync(req);
        await _runningTask;
    }

    private async Task RunRequestAsync(ScanRequest req)
    {
        _cts?.Dispose();
        var singleFile = req.Mode == ScanMode.Custom &&
                         req.CustomPaths.Count == 1 &&
                         File.Exists(req.CustomPaths[0]);
        _cts = singleFile
            ? new CancellationTokenSource(TimeSpan.FromSeconds(Math.Max(5, AppSettings.Current.TimeoutSeconds)))
            : new CancellationTokenSource();
        var token = _cts.Token;

        IsScanning = true;
        HasFinished = false;
        HasError = false;
        IsSummaryVisible = false;
        Findings.Clear();
        Logs.Clear();
        DrainPendingQueues();
        SelectedFinding = null;
        HasFindings = false;
        LogCountText = "0 条";
        ProgressPercent = 0;
        _scanTotalFiles = 0;
        _scanFluidFinalized = false;
        FluidCloudService.Update("扫描", "正在准备…", "info", sticky: true);
        IsProgressIndeterminate = true;
        ProgressStage = "正在准备…";
        CurrentFileText = string.Empty;
        ScannedCountText = "0";
        ThreatCountText = "0";
        SuspiciousCountText = "0";
        ElapsedText = "00:00";
        SpeedText = string.Empty;
        StatusText = "正在启动多线程扫描引擎…";
        StatusBrush = VerdictPalette.Neutral;

        var sw = Stopwatch.StartNew();

        void OnFinding(ScanFinding f)
        {
            _pendingFindings.Enqueue(f);
            ScheduleUiPump();
        }

        void OnLog(InferenceLogEntry e)
        {
            if (!LogEnabled)
            {
                return;
            }

            _pendingLogs.Enqueue(new LogItem(e));
            ScheduleUiPump();
        }

        void OnProgress(ScanProgress p)
        {
            // 进度只需要最新值，旧的直接覆盖，避免 120ms 一条的队列堆积。
            Interlocked.Exchange(ref _latestProgress, p);
            ScheduleUiPump();
        }

        try
        {
            var summary = await ScanEngine.RunAsync(req, OnFinding, OnLog, OnProgress, token);
            sw.Stop();
            ApplyFinal(summary, sw.Elapsed);
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            IsScanning = false;
            HasFinished = true;
            _scanFluidFinalized = true;
            FluidCloudService.Update("扫描", $"已取消（{ScannedCountText.Replace(" / ", "/")}）", "warning", sticky: false, holdSeconds: 3.0);
            ProgressStage = "扫描已取消";
            SummaryTitle = "扫描已取消";
            SummaryDetail = "已保留取消前的结果。";
            SummaryBrush = VerdictPalette.Neutral;
            IsSummaryVisible = true;
            StatusText = "扫描已取消。";
            StatusBrush = VerdictPalette.Neutral;
        }
        catch (FileNotFoundException ex)
        {
            IsScanning = false;
            ReportError($"找不到模型或目标文件：{ex.Message}");
        }
        catch (UnauthorizedAccessException)
        {
            IsScanning = false;
            ReportError("没有权限读取目标位置，请尝试以管理员身份运行或换一个目录。");
        }
        catch (Exception ex)
        {
            IsScanning = false;
            ReportError($"扫描失败：{ex.Message}");
        }
        finally
        {
            FlushPendingUi();
            IsScanning = false;
            if (!_scanFluidFinalized)
            {
                FluidCloudService.Update("扫描", "扫描已结束", "warning", sticky: false, holdSeconds: 3.0);
            }
            _runningTask = null;
        }
    }

    private void ScheduleUiPump()
    {
        if (Interlocked.Exchange(ref _pumpQueued, 1) == 0)
        {
            // Low 优先级：用户输入、按钮、拖动始终排在日志刷新前面。
            _dispatcher.TryEnqueue(DispatcherQueuePriority.Low, PumpUiQueue);
        }
    }

    private void PumpUiQueue()
    {
        Interlocked.Exchange(ref _pumpQueued, 0);

        // 日志关闭时只清空队列，不往 ObservableCollection 里塞任何东西。
        if (!LogEnabled)
        {
            while (_pendingLogs.TryDequeue(out _))
            {
            }
        }
        else
        {
            var appended = 0;
            while (appended < 80 && _pendingLogs.TryDequeue(out var log))
            {
                if (Logs.Count >= 400)
                {
                    Logs.RemoveAt(0);
                }

                Logs.Add(log);
                appended++;
            }

            if (appended > 0)
            {
                LogCountText = $"{Logs.Count} 条";
            }
        }

        var findings = 0;
        while (findings < 40 && _pendingFindings.TryDequeue(out var finding))
        {
            if (Findings.Count >= 500)
            {
                Findings.RemoveAt(Findings.Count - 1);
            }

            Findings.Insert(0, new FindingItem(finding));
            HasFindings = true;
            SelectedFinding ??= Findings[0];
            findings++;

            // 用户明确同意并开启自动上传时，命中恶意样本后静默提交到样本库
            if (AppSettings.Current.SampleUploadConsent && AppSettings.Current.AutoUploadSamples)
            {
                _ = SampleAutoUploader.TryAutoUploadAsync(finding);
            }
        }

        var progress = Interlocked.Exchange(ref _latestProgress, null);
        if (progress is not null)
        {
            ApplyProgress(progress);
        }

        if (!_pendingLogs.IsEmpty || !_pendingFindings.IsEmpty || Volatile.Read(ref _latestProgress) is not null)
        {
            ScheduleUiPump();
        }
    }

    private void FlushPendingUi()
    {
        // 扫描结束/取消时把队列一次清干净，保证最终结果与日志完整，不留后台 UI 回调。
        for (var i = 0; i < 64; i++)
        {
            if (_pendingLogs.IsEmpty && _pendingFindings.IsEmpty && Volatile.Read(ref _latestProgress) is null)
            {
                break;
            }

            Interlocked.Exchange(ref _pumpQueued, 0);
            PumpUiQueue();
        }
    }

    private void DrainPendingQueues()
    {
        while (_pendingLogs.TryDequeue(out _))
        {
        }

        while (_pendingFindings.TryDequeue(out _))
        {
        }

        Interlocked.Exchange(ref _latestProgress, null);
    }

    private void ApplyProgress(ScanProgress p)
    {
        if (!IsScanning)
        {
            return;
        }

        ProgressStage = p.Stage;
        if (p.TotalFiles > 0)
        {
            _scanTotalFiles = p.TotalFiles;
            IsProgressIndeterminate = false;
            ProgressPercent = p.Percent;
            ScannedCountText = $"{p.FilesScanned} / {p.TotalFiles}";
            FluidCloudService.Update("扫描", $"已完成（{p.FilesScanned}/{p.TotalFiles}）", "info", sticky: true);
        }
        else
        {
            ScannedCountText = p.FilesScanned.ToString();
            FluidCloudService.Update("扫描", $"已完成（{p.FilesScanned}）", "info", sticky: true);
        }

        ThreatCountText = p.Threats.ToString();
        SuspiciousCountText = p.Suspicious.ToString();
        ElapsedText = FormatDuration(p.Elapsed);
        SpeedText = p.FilesPerSecond >= 1 ? $"{p.FilesPerSecond:0.0} 个/秒" : string.Empty;
        CurrentFileText = p.CurrentFile;
        StatusText = $"{p.Stage} · 已分析 {p.FilesScanned} 个文件，命中 {p.Threats} 个威胁、{p.Suspicious} 项可疑";
    }

    private void ApplyFinal(ScanSummary s, TimeSpan wall)
    {
        IsScanning = false;
        HasFinished = true;
        _scanFluidFinalized = true;
        var totalFiles = Math.Max(_scanTotalFiles, s.FilesScanned);
        FluidCloudService.Update("扫描",
            s.Canceled ? $"已取消（{s.FilesScanned}/{totalFiles}）" : $"已完成（{s.FilesScanned}/{totalFiles}）",
            s.Canceled ? "warning" : s.Malicious > 0 ? "danger" : "clean",
            sticky: false, holdSeconds: 3.0);
        IsProgressIndeterminate = false;
        ProgressPercent = s.Canceled ? ProgressPercent : 100;
        ProgressStage = s.Canceled ? "扫描已取消" : "扫描完成";
        CurrentFileText = string.Empty;
        ScannedCountText = s.FilesScanned.ToString();
        ThreatCountText = s.Malicious.ToString();
        SuspiciousCountText = s.Suspicious.ToString();
        ElapsedText = FormatDuration(s.Elapsed > wall ? s.Elapsed : wall);
        SpeedText = s.Elapsed.TotalSeconds > 0.05 ? $"{s.FilesScanned / s.Elapsed.TotalSeconds:0.0} 个/秒" : string.Empty;

        var extras = new List<string>();
        if (s.Archives > 0) extras.Add($"解包 {s.Archives} 个压缩包");
        if (s.OverlayHits > 0) extras.Add($"叠加 {s.OverlayHits} 项");
        if (s.MacroHits > 0) extras.Add($"宏文档 {s.MacroHits} 个");
        if (s.CacheHits > 0) extras.Add($"增量跳过 {s.CacheHits}");
        if (s.SandboxRuns > 0)
        {
            extras.Add($"沙箱复核 {s.SandboxRuns} 次" +
                       (s.SandboxConfirmed > 0 ? $"（确认 {s.SandboxConfirmed} 个恶意" + (s.SandboxQuarantined > 0 ? $"，自动隔离 {s.SandboxQuarantined} 个）" : "）") : string.Empty));
        }
        if (s.Skipped > 0) extras.Add($"跳过 {s.Skipped}");
        if (s.Errors > 0) extras.Add($"无法读取 {s.Errors}");

        SummaryDetail =
            $"{s.ModelName} · 推理强度 {s.StrengthName} · 已分析 {s.FilesScanned} 个文件" +
            (extras.Count > 0 ? " · " + string.Join(" · ", extras) : string.Empty) +
            $" · 用时 {FormatDuration(s.Elapsed)}";

        if (s.Canceled)
        {
            SummaryTitle = $"扫描已取消 · 发现 {s.Malicious} 个威胁";
            SummaryBrush = s.Malicious > 0 ? VerdictPalette.Malicious : VerdictPalette.Neutral;
            StatusText = "扫描已取消，已保留取消前的结果。";
            StatusBrush = VerdictPalette.Neutral;
        }
        else if (s.Malicious > 0)
        {
            SummaryTitle = $"扫描完成 · 发现 {s.Malicious} 个威胁";
            SummaryBrush = VerdictPalette.Malicious;
            StatusText = $"检测到 {s.Malicious} 个恶意文件，建议立即隔离；可疑项 {s.Suspicious} 个请结合来源判断。";
            StatusBrush = VerdictPalette.Malicious;
        }
        else if (s.Suspicious > 0)
        {
            SummaryTitle = $"扫描完成 · {s.Suspicious} 项可疑";
            SummaryBrush = VerdictPalette.Warning;
            StatusText = "未发现确定的恶意文件，但有可疑项需要人工核实。";
            StatusBrush = VerdictPalette.Warning;
        }
        else
        {
            SummaryTitle = "扫描完成 · 未发现威胁";
            SummaryBrush = VerdictPalette.Clean;
            StatusText = "未发现恶意特征或叠加隐藏数据。";
            StatusBrush = VerdictPalette.Clean;
        }

        IsSummaryVisible = true;

        // 右下角 WPF 液态玻璃扫描提示（命中恶意用红色，干净用绿色）
        if (s.Malicious > 0)
        {
            ToastCenter.Malicious("扫描完成 · 发现威胁",
                $"已分析 {s.FilesScanned} 个文件，发现 {s.Malicious} 个恶意文件，建议立即隔离。",
                "查看结果", () => App.MainWindow?.NavigateTo("scan"));
        }
        else if (s.Suspicious > 0)
        {
            ToastCenter.Warning("扫描完成 · 存在可疑项", $"已分析 {s.FilesScanned} 个文件，{s.Suspicious} 项可疑需要人工核实。");
        }
        else
        {
            ToastCenter.Clean("扫描完成 · 未发现威胁", $"已分析 {s.FilesScanned} 个文件，用时 {FormatDuration(s.Elapsed)}。");
        }
    }

    public void Cancel()
    {
        if (!IsScanning)
        {
            return;
        }

        ProgressStage = "正在停止…";
        _cts?.Cancel();
    }

    /// <summary>供历史页 / 右键菜单 / 命令行调用：以自定义单文件模式扫描指定路径。</summary>
    public async Task ScanAsync(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            ReportError("文件路径为空，无法扫描。");
            return;
        }

        if (IsScanning)
        {
            Cancel();
            if (_runningTask is not null)
            {
                try
                {
                    await _runningTask;
                }
                catch
                {
                    // ignore
                }
            }
        }

        ModeIndex = 3;
        CustomPaths.Clear();
        CustomPaths.Add(path);
        UpdateCustomSummary();
        await StartAsync();
    }

    public void ReportError(string message)
    {
        HasError = true;
        ErrorMessage = message;
        StatusText = message;
        StatusBrush = VerdictPalette.Malicious;
        IsSummaryVisible = false;
    }

    /// <summary>隔离当前选中的结果（调用方必须先完成人机验证）。</summary>
    public void QuarantineSelected()
    {
        if (SelectedFinding is not { } item || !item.CanQuarantineNow)
        {
            ReportError("当前选中的结果无法隔离（可能来自压缩包内部，或文件已被移动）。");
            return;
        }

        try
        {
            var entry = QuarantineStore.Quarantine(item.Source.Path, item.Source.Score, "来自扫描页");
            item.IsQuarantined = true;
            StatusText = $"已加密移入隔离区：{entry.FileName}（{entry.Id}）";
            StatusBrush = VerdictPalette.Clean;
        }
        catch (Exception ex)
        {
            ReportError($"隔离失败：{ex.Message}");
        }
    }

    /// <summary>把当前选中的结果加入信任区（调用方必须先完成人机验证）。</summary>
    public void TrustSelected()
    {
        if (SelectedFinding is not { } item || string.IsNullOrEmpty(item.Sha256))
        {
            ReportError("当前结果没有可信任的哈希。");
            return;
        }

        try
        {
            var entry = TrustStore.Add(item.Sha256, item.Source.Path, item.FileName, item.Source.Score, "来自扫描页");
            item.IsTrusted = true;
            StatusText = $"已加入信任区：{entry.FileName}";
            StatusBrush = VerdictPalette.Clean;
        }
        catch (Exception ex)
        {
            ReportError($"加入信任区失败：{ex.Message}");
        }
    }

    public void Reset()
    {
        if (IsScanning)
        {
            Cancel();
            return;
        }

        Findings.Clear();
        Logs.Clear();
        DrainPendingQueues();
        LogCountText = "0 条";
        SelectedFinding = null;
        HasFindings = false;
        HasFinished = false;
        IsSummaryVisible = false;
        HasError = false;
        ProgressPercent = 0;
        IsProgressIndeterminate = true;
        ProgressStage = "等待开始";
        CurrentFileText = string.Empty;
        ScannedCountText = "0";
        ThreatCountText = "0";
        SuspiciousCountText = "0";
        ElapsedText = "00:00";
        SpeedText = string.Empty;
        StatusText = "选择扫描模式后开始扫描，全部计算都在本机完成。";
        StatusBrush = VerdictPalette.Neutral;
    }

    private static string FormatDuration(TimeSpan t)
    {
        if (t.TotalHours >= 1)
        {
            return $"{(int)t.TotalHours}:{t.Minutes:00}:{t.Seconds:00}";
        }

        return $"{t.Minutes:00}:{t.Seconds:00}";
    }
}