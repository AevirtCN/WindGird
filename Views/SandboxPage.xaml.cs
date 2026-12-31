using System.Collections.ObjectModel;
using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.UI;
using WindGird.UI.Services;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.Security;
using WindGird.UI.Services.Wpf;

namespace WindGird.UI.Views;

public sealed class SandboxEventItem
{
    public string TimeText { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
    public string KindLabel { get; set; } = string.Empty;
    public string CategoryKey { get; set; } = string.Empty;
    public Brush AccentBrush { get; set; } = new SolidColorBrush(Color.FromArgb(255, 107, 114, 128));
    public Brush ChipBrush { get; set; } = new SolidColorBrush(Color.FromArgb(24, 107, 114, 128));
}

public sealed partial class SandboxPage : Page
{
    private const long MaxAnalysisBytes = 64L * 1024 * 1024;

    private string? _selectedPath;
    private CancellationTokenSource? _cts;
    private SandboxResult? _lastResult;
    private VirusFamilyResult? _lastFamily;
    private string? _lastHash;
    private readonly List<SandboxEventItem> _allEvents = [];
    private readonly DispatcherTimer _elapsedTimer = new() { Interval = TimeSpan.FromMilliseconds(100) };
    private readonly DispatcherTimer _replayTimer = new() { Interval = TimeSpan.FromMilliseconds(420) };
    private readonly System.Diagnostics.Stopwatch _runWatch = new();
    private int _replayIndex;
    private bool _isReplaying;
    private bool _blockToastShown;

    private int _processCount;
    private int _commandCount;
    private int _fileCount;
    private int _registryCount;
    private int _networkCount;

    public ObservableCollection<SandboxEventItem> Events { get; } = [];

    public SandboxPage()
    {
        InitializeComponent();
        _elapsedTimer.Tick += (_, _) =>
        {
            if (_runWatch.IsRunning)
            {
                StatElapsed.Text = _runWatch.Elapsed.TotalSeconds.ToString("0.0") + "s";
            }
        };
        _replayTimer.Tick += (_, _) => ReplayTick();
        ResetDashboard(keepFile: true);
    }

    private static SolidColorBrush Brush(byte a, byte r, byte g, byte b) => new(Color.FromArgb(a, r, g, b));

    private static SolidColorBrush AccentFor(string category, string severity)
    {
        if (severity == "danger") return Brush(255, 196, 43, 28);
        if (severity == "warn") return Brush(255, 157, 93, 0);
        if (severity == "ok") return Brush(255, 16, 124, 16);
        return category switch
        {
            "process" => Brush(255, 47, 107, 209),
            "file" => Brush(255, 16, 124, 16),
            "registry" => Brush(255, 124, 77, 184),
            "network" => Brush(255, 202, 80, 16),
            _ => Brush(255, 107, 114, 128)
        };
    }

    private void SetStatus(string text, Color color)
    {
        StatusText.Text = text;
        StatusDot.Background = new SolidColorBrush(color);
    }

    private void OpenFilePicker()
    {
        if (_cts is not null) return;
        try
        {
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            var path = NativeFileDialog.PickFile(
                hwnd,
                "选择沙箱样本文件",
                "可执行文件与样本 (*.exe;*.dll;*.scr;*.com;*.bat;*.cmd;*.msi;*.sys;*.bin)",
                "*.exe;*.dll;*.scr;*.com;*.bat;*.cmd;*.msi;*.sys;*.bin;*.*");
            if (string.IsNullOrWhiteSpace(path)) return;
            SetSelectedFile(path);
        }
        catch (Exception ex)
        {
            ShowStatus("选择文件失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private void DropZone_Tapped(object sender, Microsoft.UI.Xaml.Input.TappedRoutedEventArgs e)
    {
        OpenFilePicker();
    }

    /// <summary>外部入口（右键菜单 / 托盘 / 下载预检）把文件直接送到沙箱页。</summary>
    public void PrepareSample(string path)
    {
        SetSelectedFile(path);
    }

    private void SetSelectedFile(string path)
    {
        if (!File.Exists(path))
        {
            ShowStatus("文件不存在", "选择的文件不存在或已被移动：" + path, InfoBarSeverity.Warning);
            return;
        }

        _selectedPath = path;
        _lastResult = null;
        _lastFamily = null;
        _lastHash = null;
        _blockToastShown = false;
        FileNameText.Text = Path.GetFileName(path);
        FilePathText.Text = path;
        ToolTipService.SetToolTip(FileNameText, path);
        RunButton.IsEnabled = true;
        CancelButton.IsEnabled = false;
        ExportButton.IsEnabled = false;
        ExportHtmlButton.IsEnabled = false;
        TrustButton.IsEnabled = false;
        CopyButton.IsEnabled = false;
        QuarantineButton.IsEnabled = false;
        ResetDashboard(keepFile: true);
        SetStatus("就绪", Color.FromArgb(255, 107, 114, 128));
        HashText.Text = "正在计算 SHA-256…";
        _ = RefreshHashAsync(path);
    }

    private async Task RefreshHashAsync(string path)
    {
        try
        {
            var sha = await Task.Run(() => TrustStore.ComputeSha256File(path));
            if (string.Equals(_selectedPath, path, StringComparison.OrdinalIgnoreCase))
            {
                _lastHash = sha;
                HashText.Text = "SHA-256 " + sha[..16] + "…";
                ToolTipService.SetToolTip(HashText, sha);
            }
        }
        catch
        {
            if (string.Equals(_selectedPath, path, StringComparison.OrdinalIgnoreCase))
            {
                HashText.Text = "SHA-256 计算失败";
            }
        }
    }

    private void ResetDashboard(bool keepFile)
    {
        StopReplay(restoreAll: false);
        _allEvents.Clear();
        Events.Clear();
        _processCount = 0;
        _commandCount = 0;
        _fileCount = 0;
        _registryCount = 0;
        _networkCount = 0;
        EventCountText.Text = "0 条事件";
        UpdateStats();
        EmptyState.Visibility = Visibility.Visible;
        VerdictText.Text = "等待运行";
        MetaText.Text = string.IsNullOrWhiteSpace(_selectedPath)
            ? "选择样本并点击「在沙箱中运行」"
            : "文件已就绪，点击「在沙箱中运行」";
        DetailText.Text = "运行后将在这里显示摘要与判定依据。";
        ScoreText.Text = "0";
        ScoreBar.Value = 0;
        ScoreBar.Foreground = Brush(255, 107, 114, 128);
        VerdictAccent.Background = Brush(255, 107, 114, 128);
        FamilyBadge.Visibility = Visibility.Collapsed;
        FamilyText.Text = string.Empty;
        BlockBadge.Visibility = Visibility.Collapsed;
        ReplayButton.IsEnabled = false;
        if (ReplayButtonText is not null) ReplayButtonText.Text = "回放时间线";
        StatElapsed.Text = "0.0s";
    }

    private void UpdateStats()
    {
        StatProcesses.Text = _processCount.ToString();
        StatCommands.Text = _commandCount.ToString();
        StatFiles.Text = _fileCount.ToString();
        StatRegistry.Text = _registryCount.ToString();
        StatNetwork.Text = _networkCount.ToString();
    }

    private void Page_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = "松手送入沙箱";
            e.DragUIOverride.IsCaptionVisible = true;
        }
        else
        {
            e.AcceptedOperation = DataPackageOperation.None;
        }
    }

    private async void Page_Drop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems)) return;
        try
        {
            var items = await e.DataView.GetStorageItemsAsync();
            var files = items.OfType<IStorageFile>()
                .Where(f => !string.IsNullOrWhiteSpace(f.Path))
                .Select(f => f.Path)
                .ToList();
            if (files.Count == 0)
            {
                ShowStatus("无法读取拖入内容", "请拖入一个本地样本文件。", InfoBarSeverity.Warning);
                return;
            }
            if (files.Count > 1)
            {
                ShowStatus("一次只运行一个样本", "已选择拖入列表中的第一个文件：" + Path.GetFileName(files[0]), InfoBarSeverity.Informational);
            }
            SetSelectedFile(files[0]);
        }
        catch (Exception ex)
        {
            ShowStatus("读取拖入文件失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private async void RunButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_selectedPath) || _cts is not null) return;
        var timeoutSec = TimeoutBox.SelectedIndex switch { 0 => 0, 1 => 4, 2 => 8, 3 => 12, 4 => 30, _ => 0 };
        _cts = timeoutSec > 0
            ? new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSec + 20))
            : new CancellationTokenSource();

        ResetDashboard(keepFile: true);
        _blockToastShown = false;
        BusyRing.IsActive = true;
        RunButton.IsEnabled = false;
        CancelButton.IsEnabled = true;
        ExportButton.IsEnabled = false;
        ExportHtmlButton.IsEnabled = false;
        TrustButton.IsEnabled = false;
        CopyButton.IsEnabled = false;
        QuarantineButton.IsEnabled = false;
        ReplayButton.IsEnabled = false;
        BlockBadge.Visibility = Visibility.Collapsed;
        VerdictText.Text = "沙箱运行中…";
        MetaText.Text = timeoutSec > 0
            ? $"运行时限 {timeoutSec} 秒 · Low IL 低完整性令牌 + Job Object"
            : "无时间限制 · 持续运行，点击「取消」结束 · Low IL 低完整性令牌 + Job Object";
        DetailText.Text = "样本已按原路径启动，正在实时捕获进程命令、文件改动、注册表与网络活动…";
        SetStatus("运行中", Color.FromArgb(255, 47, 107, 209));
        SetSelectedFileHighlight(true);
        StatusBar.IsOpen = false;

        _runWatch.Restart();
        _elapsedTimer.Start();
        AddEvent(new SandboxEvent
        {
            OffsetMs = 0,
            Category = "status",
            Title = "准备启动沙箱",
            Detail = $"样本：{Path.GetFileName(_selectedPath)} · 原路径运行 · {(timeoutSec > 0 ? $"{timeoutSec} 秒时限" : "无时间限制")}",
            Severity = "info"
        });

        Action<SandboxEvent> onEvent = ev => DispatcherQueue.TryEnqueue(() => AddEvent(ev));
        try
        {
            var path = _selectedPath;
            var result = await Task.Run(() =>
            {
                var data = ReadSamplePrefix(path);
                var sha = TrustStore.ComputeSha256File(path);
                var family = VirusFamilyModel.Classify(data, ApiStringAnalyzer.Analyze(data), EntropyAnalyzer.Analyze(data));
                var r = SandboxService.RunOnDiskFile(path, Path.GetFileName(path), timeoutSec * 1000, _cts.Token, onEvent);
                return (r, family, sha);
            });

            _runWatch.Stop();
            _elapsedTimer.Stop();
            var sb = result.r;
            var fam = result.family;
            _lastResult = sb;
            _lastFamily = fam;
            _lastHash = result.sha;
            HashText.Text = "SHA-256 " + result.sha[..16] + "…";
            ToolTipService.SetToolTip(HashText, result.sha);

            var verdictShort = sb.Verdict switch { "malicious" => "恶意", "suspicious" => "可疑", _ => "未发现明显恶意行为" };
            var verdictColor = sb.Verdict switch
            {
                "malicious" => Color.FromArgb(255, 196, 43, 28),
                "suspicious" => Color.FromArgb(255, 157, 93, 0),
                _ => Color.FromArgb(255, 16, 124, 16)
            };
            VerdictText.Text = verdictShort;
            MetaText.Text = $"运行方式：{sb.Method} · {(sb.Executed ? "已在沙箱中真实运行" : "静态复核（未执行）")} · 耗时 {sb.ElapsedMs} ms" +
                            (sb.Blocked ? " · 已自动阻断并终止进程树" : string.Empty) +
                            (fam.Recognized ? $" · 家族：{fam.Family}（置信度 {fam.Confidence}%）" : string.Empty);
            var lines = new List<string>();
            if (!string.IsNullOrWhiteSpace(sb.Summary)) lines.Add("摘要：" + sb.Summary);
            if (!string.IsNullOrWhiteSpace(fam.Detail)) lines.Add("家族依据：" + fam.Detail);
            if (sb.Reasons.Count > 0)
            {
                lines.Add("行为时间线：" + string.Join("；", sb.Reasons));
            }
            DetailText.Text = lines.Count > 0 ? string.Join("\n", lines) : "未观察到可疑行为。";
            ToolTipService.SetToolTip(DetailText, DetailText.Text);
            ScoreText.Text = sb.Score.ToString();
            ScoreBar.Value = sb.Score;
            var vBrush = new SolidColorBrush(verdictColor);
            VerdictAccent.Background = vBrush;
            ScoreBar.Foreground = vBrush;
            if (fam.Recognized)
            {
                FamilyText.Text = $"家族判定 · {fam.Family} {fam.Confidence}%";
                FamilyBadge.Visibility = Visibility.Visible;
            }
            else
            {
                FamilyBadge.Visibility = Visibility.Collapsed;
            }
            BlockBadge.Visibility = sb.Blocked ? Visibility.Visible : Visibility.Collapsed;
            SetStatus(sb.Verdict switch { "malicious" => sb.Blocked ? "已阻断威胁" : "发现威胁", "suspicious" => "可疑", _ => "已完成" }, verdictColor);
            AddEvent(new SandboxEvent
            {
                OffsetMs = sb.ElapsedMs,
                Category = "status",
                Title = $"复核完成 · {verdictShort}",
                Detail = $"行为评分 {sb.Score} / 100" +
                         (sb.Reasons.Count > 0 ? $" · {sb.Reasons.Count} 项判定依据" : " · 未发现异常行为") +
                         (fam.Recognized ? $" · 家族 {fam.Family}" : string.Empty),
                Severity = sb.Verdict == "malicious" ? "danger" : sb.Verdict == "suspicious" ? "warn" : "ok"
            });

            ExportButton.IsEnabled = true;
            ExportHtmlButton.IsEnabled = true;
            ReplayButton.IsEnabled = _allEvents.Count > 0;
            TrustButton.IsEnabled = File.Exists(path);
            CopyButton.IsEnabled = true;
            QuarantineButton.IsEnabled = (sb.IsMalicious || sb.Blocked) && File.Exists(path);
            Services.AuditLog.Write("onesync", "sandbox-ui-run", sb.IsMalicious, $"verdict={sb.Verdict} score={sb.Score} blocked={sb.Blocked} family={fam.Family} file={Path.GetFileName(path)}");
        }
        catch (OperationCanceledException)
        {
            _runWatch.Stop();
            _elapsedTimer.Stop();
            VerdictText.Text = "已取消";
            MetaText.Text = "沙箱运行已取消，样本进程树已强制结束。";
            DetailText.Text = "已回收沙箱进程树与临时目录，未生成最终结论。";
            ScoreText.Text = "0";
            ScoreBar.Value = 0;
            SetStatus("已取消", Color.FromArgb(255, 157, 93, 0));
            AddEvent(new SandboxEvent
            {
                OffsetMs = _runWatch.ElapsedMilliseconds,
                Category = "status",
                Title = "沙箱运行已取消",
                Detail = "样本进程树与临时目录已回收。",
                Severity = "warn"
            });
        }
        catch (Exception ex)
        {
            _runWatch.Stop();
            _elapsedTimer.Stop();
            VerdictText.Text = "沙箱运行失败";
            MetaText.Text = "未能完成动态复核。";
            DetailText.Text = ex.Message;
            SetStatus("失败", Color.FromArgb(255, 196, 43, 28));
            AddEvent(new SandboxEvent
            {
                OffsetMs = _runWatch.ElapsedMilliseconds,
                Category = "status",
                Title = "沙箱运行失败",
                Detail = ex.Message,
                Severity = "danger"
            });
        }
        finally
        {
            BusyRing.IsActive = false;
            CancelButton.IsEnabled = false;
            RunButton.IsEnabled = !string.IsNullOrWhiteSpace(_selectedPath);
            _cts?.Dispose();
            _cts = null;
            SetSelectedFileHighlight(false);
        }
    }

    private void SetSelectedFileHighlight(bool running)
    {
        DropZone.Opacity = running ? 0.65 : 1.0;
    }

    private void CountItem(SandboxEventItem item)
    {
        if (item.CategoryKey == "process")
        {
            _processCount++;
            _commandCount++;
        }
        else if (item.CategoryKey == "file") _fileCount++;
        else if (item.CategoryKey == "registry") _registryCount++;
        else if (item.CategoryKey == "network") _networkCount++;
    }

    private void AddEvent(SandboxEvent ev)
    {
        var kindLabel = ev.Category switch
        {
            "process" => "进程",
            "file" => "文件",
            "registry" => "注册表",
            "network" => "网络",
            "block" => "阻断",
            _ => "状态"
        };

        if (ev.Category == "block" && !_blockToastShown)
        {
            _blockToastShown = true;
            try
            {
                ToastCenter.Malicious("已实时阻断高危行为", $"{ev.Title}\n{ev.Detail}\n整个 Job 进程树已终止，可在沙箱页隔离样本。");
            }
            catch { }
        }

        var accent = AccentFor(ev.Category, ev.Severity);
        var chip = new SolidColorBrush(Color.FromArgb(26, accent.Color.R, accent.Color.G, accent.Color.B));
        var item = new SandboxEventItem
        {
            TimeText = "+" + (ev.OffsetMs / 1000.0).ToString("0.00") + "s",
            Title = ev.Title,
            Detail = ev.Detail,
            KindLabel = kindLabel,
            CategoryKey = ev.Category,
            AccentBrush = accent,
            ChipBrush = chip
        };
        _allEvents.Add(item);
        EventCountText.Text = $"{_allEvents.Count} 条事件";
        if (_isReplaying) return;
        CountItem(item);
        UpdateStats();
        if (MatchesFilter(item)) Events.Add(item);
        EmptyState.Visibility = Events.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        try { EventsList.ScrollIntoView(item); } catch { }
        if (_cts is null) ReplayButton.IsEnabled = _allEvents.Count > 0;
    }

    private bool MatchesFilter(SandboxEventItem item)
    {
        var index = FilterBox?.SelectedIndex ?? 0;
        return index switch
        {
            1 => item.CategoryKey == "process",
            2 => item.CategoryKey == "file",
            3 => item.CategoryKey == "registry",
            4 => item.CategoryKey == "network",
            _ => true
        };
    }

    private void FilterBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isReplaying) return;
        if (Events is null || _allEvents is null || EmptyState is null) return;
        Events.Clear();
        foreach (var item in _allEvents)
        {
            if (MatchesFilter(item)) Events.Add(item);
        }
        EmptyState.Visibility = Events.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ReplayButton_Click(object sender, RoutedEventArgs e)
    {
        if (_isReplaying)
        {
            StopReplay(restoreAll: true);
            return;
        }
        if (_allEvents.Count == 0) return;
        _isReplaying = true;
        _replayIndex = 0;
        ReplayButtonText.Text = "停止回放";
        FilterBox.SelectedIndex = 0;
        Events.Clear();
        _processCount = 0;
        _commandCount = 0;
        _fileCount = 0;
        _registryCount = 0;
        _networkCount = 0;
        UpdateStats();
        EmptyState.Visibility = Visibility.Collapsed;
        _replayTimer.Start();
    }

    private void ReplayTick()
    {
        if (!_isReplaying) return;
        if (_replayIndex >= _allEvents.Count)
        {
            StopReplay(restoreAll: true);
            return;
        }
        var item = _allEvents[_replayIndex++];
        if (MatchesFilter(item))
        {
            CountItem(item);
            UpdateStats();
            Events.Add(item);
            try { EventsList.ScrollIntoView(item); } catch { }
        }
        if (_replayIndex >= _allEvents.Count)
        {
            StopReplay(restoreAll: true);
        }
    }

    private void StopReplay(bool restoreAll)
    {
        try { _replayTimer.Stop(); } catch { }
        _isReplaying = false;
        if (ReplayButtonText is not null) ReplayButtonText.Text = "回放时间线";
        if (!restoreAll || _allEvents is null || Events is null) return;
        Events.Clear();
        _processCount = 0;
        _commandCount = 0;
        _fileCount = 0;
        _registryCount = 0;
        _networkCount = 0;
        foreach (var item in _allEvents)
        {
            CountItem(item);
            if (MatchesFilter(item)) Events.Add(item);
        }
        UpdateStats();
        EmptyState.Visibility = Events.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static byte[] ReadSamplePrefix(string path)
    {
        var fi = new FileInfo(path);
        if (fi.Length <= MaxAnalysisBytes) return File.ReadAllBytes(path);
        var buffer = new byte[MaxAnalysisBytes];
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = fs.Read(buffer, offset, buffer.Length - offset);
            if (read <= 0) break;
            offset += read;
        }
        if (offset < buffer.Length) Array.Resize(ref buffer, offset);
        return buffer;
    }

    private void ExportButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastResult is null || string.IsNullOrWhiteSpace(_selectedPath) || string.IsNullOrWhiteSpace(_lastHash)) return;
        try
        {
            var baseName = Path.GetFileNameWithoutExtension(_selectedPath);
            foreach (var c in Path.GetInvalidFileNameChars()) baseName = baseName.Replace(c, '_');
            var defaultName = $"WindGird27H2-沙箱复核-{baseName}-{DateTime.Now:yyyyMMdd-HHmmss}.md";
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            var savePath = NativeFileDialog.SaveFile(hwnd, "导出沙箱复核报告", defaultName, "Markdown 文档 (*.md)", "*.md", ".md");
            if (string.IsNullOrWhiteSpace(savePath)) return;
            if (!savePath.EndsWith(".md", StringComparison.OrdinalIgnoreCase)) savePath += ".md";
            File.WriteAllText(savePath, BuildReport(), new UTF8Encoding(true));
            ShowStatus("复核报告已导出", savePath, InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("导出复核报告失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private void ExportHtmlButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastResult is null || string.IsNullOrWhiteSpace(_selectedPath) || string.IsNullOrWhiteSpace(_lastHash)) return;
        try
        {
            var baseName = Path.GetFileNameWithoutExtension(_selectedPath);
            foreach (var c in Path.GetInvalidFileNameChars()) baseName = baseName.Replace(c, '_');
            var defaultName = $"WindGird27H2-沙箱复核-{baseName}-{DateTime.Now:yyyyMMdd-HHmmss}.html";
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            var savePath = NativeFileDialog.SaveFile(hwnd, "导出可分享 HTML 报告", defaultName, "HTML 报告 (*.html)", "*.html", ".html");
            if (string.IsNullOrWhiteSpace(savePath)) return;
            if (!savePath.EndsWith(".html", StringComparison.OrdinalIgnoreCase)) savePath += ".html";
            File.WriteAllText(savePath, BuildHtmlReport(), new UTF8Encoding(true));
            ShowStatus("可分享 HTML 报告已导出", savePath, InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("导出 HTML 报告失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private string BuildHtmlReport()
    {
        if (_lastResult is null || string.IsNullOrWhiteSpace(_selectedPath) || string.IsNullOrWhiteSpace(_lastHash))
        {
            return string.Empty;
        }
        long size = 0;
        try { size = new FileInfo(_selectedPath).Length; } catch { }
        return SandboxHtmlReport.Build(
            Path.GetFileName(_selectedPath), _selectedPath, _lastHash, size,
            _lastResult, _lastFamily, BuildReportEvents(),
            _processCount, _commandCount, _fileCount, _registryCount, _networkCount);
    }

    private List<SandboxReportEvent> BuildReportEvents()
    {
        var list = new List<SandboxReportEvent>(_allEvents.Count);
        foreach (var item in _allEvents)
        {
            var offset = ParseOffsetMs(item.TimeText);
            list.Add(new SandboxReportEvent
            {
                OffsetMs = offset,
                TimeText = item.TimeText,
                Category = item.CategoryKey,
                KindLabel = item.KindLabel,
                Title = item.Title,
                Detail = item.Detail,
                Severity = item.CategoryKey == "block" ? "danger" : string.Empty
            });
        }
        return list;
    }

    private static long ParseOffsetMs(string timeText)
    {
        var t = (timeText ?? string.Empty).Trim().TrimStart('+').TrimEnd('s');
        return double.TryParse(t, System.Globalization.NumberStyles.Float,
            System.Globalization.CultureInfo.InvariantCulture, out var sec)
            ? (long)Math.Round(sec * 1000)
            : 0;
    }

    private string BuildReport()
    {
        var sb = _lastResult!;
        var fam = _lastFamily;
        var verdict = sb.Verdict switch { "malicious" => "恶意", "suspicious" => "可疑", _ => "未发现明显恶意行为" };
        var text = new StringBuilder();
        text.AppendLine("# WindGird 27H2 沙箱复核报告");
        text.AppendLine();
        text.AppendLine($"- 生成时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
        text.AppendLine($"- 样本文件：`{Path.GetFileName(_selectedPath)}`");
        text.AppendLine($"- 文件路径：`{_selectedPath}`");
        try { text.AppendLine($"- 文件大小：{new FileInfo(_selectedPath!).Length:N0} 字节"); }
        catch { text.AppendLine("- 文件大小：未知"); }
        text.AppendLine($"- SHA-256：`{_lastHash}`");
        text.AppendLine($"- 复核结论：{verdict}（行为评分 {sb.Score} / 100）");
        if (sb.Blocked) text.AppendLine("- 实时阻断：已自动阻断高危行为并终止整个进程树");
        text.AppendLine($"- 运行方式：{sb.Method} · {(sb.Executed ? "已在沙箱中真实运行" : "静态复核（未执行）")}");
        text.AppendLine($"- 耗时：{sb.ElapsedMs} ms");
        if (fam is not null) text.AppendLine($"- 家族判定：{(fam.Recognized ? fam.Family + $"（置信度 {fam.Confidence}%）" : "未识别")}");
        text.AppendLine();
        text.AppendLine("## 实时行为统计");
        text.AppendLine();
        text.AppendLine($"- 进程：{_processCount} · 命令：{_commandCount} · 文件改动：{_fileCount} · 注册表：{_registryCount} · 网络：{_networkCount}");
        text.AppendLine();
        text.AppendLine("## 实时行为流");
        text.AppendLine();
        if (_allEvents.Count == 0)
        {
            text.AppendLine("（无实时事件）");
        }
        else
        {
            foreach (var ev in _allEvents)
            {
                text.AppendLine($"- [{ev.TimeText}] [{ev.KindLabel}] {ev.Title} — {ev.Detail}");
            }
        }
        text.AppendLine();
        text.AppendLine("## 摘要");
        text.AppendLine();
        text.AppendLine(string.IsNullOrWhiteSpace(sb.Summary) ? "（无摘要）" : sb.Summary);
        text.AppendLine();
        if (fam is not null && !string.IsNullOrWhiteSpace(fam.Detail))
        {
            text.AppendLine("## 家族依据");
            text.AppendLine();
            text.AppendLine(fam.Detail);
            text.AppendLine();
        }
        text.AppendLine("## 判定依据 / 行为时间线");
        text.AppendLine();
        if (sb.Reasons.Count == 0) text.AppendLine("未观察到可疑行为。");
        else for (var i = 0; i < sb.Reasons.Count; i++) text.AppendLine($"{i + 1}. {sb.Reasons[i]}");
        return text.ToString();
    }

    private void CopyButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastResult is null) return;
        try
        {
            var sb = _lastResult;
            var verdict = sb.Verdict switch { "malicious" => "恶意", "suspicious" => "可疑", _ => "未发现明显恶意行为" };
            var text = new StringBuilder();
            text.AppendLine($"WindGird 27H2 沙箱复核：{verdict}（{sb.Score} / 100）");
            if (sb.Blocked) text.AppendLine("实时阻断：已自动阻断高危行为并终止整个进程树");
            text.AppendLine($"文件：{Path.GetFileName(_selectedPath)}");
            if (!string.IsNullOrWhiteSpace(_lastHash)) text.AppendLine($"SHA-256：{_lastHash}");
            if (!string.IsNullOrWhiteSpace(sb.Summary)) text.AppendLine(sb.Summary);
            if (sb.Reasons.Count > 0)
            {
                text.AppendLine("判定依据：");
                for (var i = 0; i < sb.Reasons.Count; i++) text.AppendLine($"{i + 1}. {sb.Reasons[i]}");
            }
            var dp = new DataPackage();
            dp.SetText(text.ToString());
            Clipboard.SetContent(dp);
            ShowStatus("摘要已复制", "复核结论与判定依据已复制到剪贴板。", InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("复制失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private async void TrustButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_selectedPath) || !File.Exists(_selectedPath))
        {
            ShowStatus("无法加入信任区", "样本文件已不存在或已被移动。", InfoBarSeverity.Error);
            return;
        }
        try
        {
            var path = _selectedPath;
            var name = Path.GetFileName(path);
            var sha = _lastHash ?? await Task.Run(() => TrustStore.ComputeSha256File(path));
            var ok = await DangerActionGuard.ConfirmAsync(
                XamlRoot, "确认信任这个文件？",
                $"文件：{name}\nSHA-256：{sha[..16]}…\n加入后该哈希会被直接放行，不再触发隔离；文件内容变化后哈希不同将自动失效。");
            if (!ok) return;
            TrustStore.Add(sha, path, name, 0d, "沙箱复核后手动信任");
            AuditLog.Write("trust", "add", true, path);
            ShowStatus("已加入信任区", $"已信任：{name}", InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("加入信任区失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private void RecentDownloadButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            if (!Directory.Exists(dir))
            {
                ShowStatus("没有下载目录", "未找到当前用户的 Downloads 目录。", InfoBarSeverity.Warning);
                return;
            }
            var risky = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".com", ".pif", ".jar", ".zip", ".7z", ".rar"
            };
            var latest = new DirectoryInfo(dir).EnumerateFiles()
                .Where(f => risky.Contains(f.Extension))
                .OrderByDescending(f => f.LastWriteTimeUtc)
                .FirstOrDefault();
            if (latest is null)
            {
                ShowStatus("最近下载里没有可复核文件", "Downloads 目录下没有找到 exe / msi / 脚本或压缩包。", InfoBarSeverity.Informational);
                return;
            }
            SetSelectedFile(latest.FullName);
            ShowStatus("已选择最近下载", latest.Name, InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("读取下载目录失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private async void QuarantineButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastResult is null || string.IsNullOrWhiteSpace(_selectedPath) || !File.Exists(_selectedPath)) return;
        try
        {
            var path = _selectedPath;
            var name = Path.GetFileName(path);
            var ok = await DangerActionGuard.ConfirmAsync(
                XamlRoot, "隔离这个样本？",
                $"文件：{name}\n行为评分：{_lastResult.Score} / 100\n隔离后原文件会被加密移入隔离区并销毁原文件，可在隔离区恢复。");
            if (!ok) return;
            var entry = await Task.Run(() => QuarantineStore.Quarantine(path, _lastResult.Score / 100.0, "沙箱复核后手动隔离"));
            QuarantineButton.IsEnabled = false;
            TrustButton.IsEnabled = false;
            RunButton.IsEnabled = false;
            FileNameText.Text = "已隔离 · " + name;
            FilePathText.Text = entry.Id;
            SetStatus("已隔离", Color.FromArgb(255, 16, 124, 16));
            ShowStatus("样本已隔离", $"已加密移入隔离区：{name}", InfoBarSeverity.Success);
            AuditLog.Write("onesync", "sandbox-quarantine", true, $"file={name} id={entry.Id}");
        }
        catch (Exception ex)
        {
            ShowStatus("隔离样本失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private void ShowStatus(string title, string message, InfoBarSeverity severity)
    {
        StatusBar.Title = title;
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.IsOpen = true;
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        try { _cts?.Cancel(); } catch { }
    }
}
