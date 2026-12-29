using System.Collections.Specialized;
using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using WindGird.UI.Services;
using WindGird.UI.Services.Security;
using WindGird.UI.ViewModels;

namespace WindGird.UI.Views;

public sealed partial class ScanPage : Page
{
    public ScanViewModel ViewModel => ScanViewModel.Shared;

    private readonly Brush _normalBorder;
    private readonly Brush _accentBorder;
    private bool _scrollQueued;
    private bool _eventsHooked;

    public ScanPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;

        _normalBorder = (Brush)Application.Current.Resources["ControlStrokeColorDefaultBrush"];
        _accentBorder = (Brush)Application.Current.Resources["AccentFillColorDefaultBrush"];

        Loaded += (_, _) =>
        {
            if (!_eventsHooked)
            {
                _eventsHooked = true;
                ViewModel.PropertyChanged += ViewModel_PropertyChanged;
                ViewModel.Logs.CollectionChanged += Logs_CollectionChanged;
            }
            RefreshModeButtons();
            GlassTheme.ApplyToTree(this);
        };
        Unloaded += (_, _) =>
        {
            if (_eventsHooked)
            {
                _eventsHooked = false;
                ViewModel.PropertyChanged -= ViewModel_PropertyChanged;
                ViewModel.Logs.CollectionChanged -= Logs_CollectionChanged;
            }
        };

        RefreshModeButtons();
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        // 正在扫描时切走再回来：保留当前扫描状态，不要用设置文件把界面重置成空/默认值。
        if (!ViewModel.IsScanning)
        {
            ViewModel.LoadFromSettings();
        }
        ViewModel.RefreshDrives();
        RefreshModeButtons();
        GlassTheme.ApplyToTree(this);
        if (!ViewModel.IsScanning)
        {
            await ViewModel.RefreshModelStatusAsync();
        }
    }

    /// <summary>供历史页 / 右键菜单 / 命令行调用：切到本页并立刻以自定义模式扫描指定文件。</summary>
    public Task StartScanAsync(string path)
    {
        RefreshModeButtons();
        return ViewModel.ScanAsync(path);
    }

    /// <summary>供概览页快捷入口调用：切换扫描模式但不自动开始。</summary>
    public void PrepareMode(int modeIndex)
    {
        ViewModel.SelectMode(modeIndex);
        RefreshModeButtons();
    }

    private void ViewModel_PropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ScanViewModel.ModeIndex))
        {
            RefreshModeButtons();
        }
    }

    private void Logs_CollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action != NotifyCollectionChangedAction.Add || ViewModel.Logs.Count == 0 || _scrollQueued)
        {
            return;
        }

        // 批量日志到达时只滚动到末尾一次，避免每条 Add 都触发 ScrollIntoView 拖垮 UI 布局。
        _scrollQueued = true;
        DispatcherQueue.TryEnqueue(() =>
        {
            _scrollQueued = false;
            try
            {
                if (ViewModel.Logs.Count > 0)
                {
                    LogList.ScrollIntoView(ViewModel.Logs[^1]);
                }
            }
            catch
            {
                // 列表还没布局好时忽略
            }
        });
    }

    private void RefreshModeButtons()
    {
        var accent = (Style)Application.Current.Resources["AccentButtonStyle"];
        var ghost = (Style)Application.Current.Resources["GhostButton"];
        var buttons = new[] { ModeSmartBtn, ModeFullBtn, ModePartBtn, ModeCustomBtn };

        for (var i = 0; i < buttons.Length; i++)
        {
            var b = buttons[i];
            b.Style = i == ViewModel.ModeIndex ? accent : ghost;
            b.Padding = new Thickness(8, 10, 8, 10);
            b.CornerRadius = new CornerRadius(GlassTheme.OtherCornerRadius);
            b.HorizontalAlignment = HorizontalAlignment.Stretch;
            b.HorizontalContentAlignment = HorizontalAlignment.Center;
        }
    }

    // ================= 模式 =================
    private void ModeButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string tag } && int.TryParse(tag, out var idx))
        {
            ViewModel.SelectMode(idx);
            RefreshModeButtons();
        }
    }

    // ================= 扫描控制 =================
    private async void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.IsScanning)
        {
            ViewModel.Cancel();
            return;
        }

        await ViewModel.StartAsync();
    }

    private void ResetButton_Click(object sender, RoutedEventArgs e) => ViewModel.Reset();

    private void LogToggleButton_Click(object sender, RoutedEventArgs e) => ViewModel.ToggleLiveLog();

    // ================= 文件 / 文件夹选择 =================
    private async void PickFilesButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker
            {
                ViewMode = PickerViewMode.List,
                SuggestedStartLocation = PickerLocationId.Downloads
            };
            picker.FileTypeFilter.Add("*");

            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);

            var files = await picker.PickMultipleFilesAsync();
            if (files is null || files.Count == 0)
            {
                return;
            }

            ViewModel.AddCustomPaths(files.Select(f => f.Path));
        }
        catch (Exception ex)
        {
            ViewModel.ReportError($"文件选择失败：{ex.Message}");
        }
    }

    private async void PickFolderButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FolderPicker
            {
                SuggestedStartLocation = PickerLocationId.Downloads
            };
            picker.FileTypeFilter.Add("*");

            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);

            var folder = await picker.PickSingleFolderAsync();
            if (folder is null)
            {
                return;
            }

            ViewModel.AddCustomPaths([folder.Path]);
        }
        catch (Exception ex)
        {
            ViewModel.ReportError($"文件夹选择失败：{ex.Message}");
        }
    }

    private void ClearCustomButton_Click(object sender, RoutedEventArgs e) => ViewModel.ClearCustomPaths();

    // ================= 分区 =================
    private void SelectAllDrives_Click(object sender, RoutedEventArgs e) => ViewModel.SetAllDrives(true);

    private void ClearDrives_Click(object sender, RoutedEventArgs e) => ViewModel.SetAllDrives(false);

    // ================= 拖放 =================
    private void DropZone_DragOver(object sender, DragEventArgs e)
    {
        if (ViewModel.IsScanning)
        {
            e.AcceptedOperation = DataPackageOperation.None;
            return;
        }

        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = "松手添加到自定义扫描列表";
            e.DragUIOverride.IsCaptionVisible = true;

            DropZone.BorderBrush = _accentBorder;
            DropZone.BorderThickness = new Thickness(2);
            DropTitleText.Text = "松开鼠标添加";
        }
        else
        {
            e.AcceptedOperation = DataPackageOperation.None;
        }
    }

    private void DropZone_DragLeave(object sender, DragEventArgs e)
    {
        DropZone.BorderBrush = _normalBorder;
        DropZone.BorderThickness = new Thickness(1);
        DropTitleText.Text = "把文件或文件夹拖到这里";
    }

    private async void DropZone_Drop(object sender, DragEventArgs e)
    {
        DropZone.BorderBrush = _normalBorder;
        DropZone.BorderThickness = new Thickness(1);
        DropTitleText.Text = "把文件或文件夹拖到这里";

        if (!e.DataView.Contains(StandardDataFormats.StorageItems) || ViewModel.IsScanning)
        {
            return;
        }

        try
        {
            var items = await e.DataView.GetStorageItemsAsync();
            var paths = new List<string>();
            foreach (var item in items)
            {
                if (item is StorageFile file)
                {
                    paths.Add(file.Path);
                }
                else if (item is StorageFolder folder)
                {
                    paths.Add(folder.Path);
                }
            }

            if (paths.Count == 0)
            {
                ViewModel.ReportError("拖入的内容不是文件或文件夹。");
                return;
            }

            ViewModel.AddCustomPaths(paths);
        }
        catch (Exception ex)
        {
            ViewModel.ReportError($"读取拖入内容失败：{ex.Message}");
        }
    }

    // ================= 结果操作 =================
    private void CopyHashButton_Click(object sender, RoutedEventArgs e)
    {
        var hash = ViewModel.SelectedFinding?.Sha256;
        if (string.IsNullOrWhiteSpace(hash))
        {
            return;
        }

        var package = new DataPackage();
        package.SetText(hash);
        Clipboard.SetContent(package);
    }

    private void OpenLocationButton_Click(object sender, RoutedEventArgs e)
    {
        var item = ViewModel.SelectedFinding;
        if (item is null)
        {
            return;
        }

        try
        {
            if (File.Exists(item.Source.Path))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{item.Source.Path}\"") { UseShellExecute = true });
            }
            else
            {
                var dir = item.Source.InArchive
                    ? item.Source.ContainerPath
                    : Path.GetDirectoryName(item.Source.Path);
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                {
                    Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
                }
            }
        }
        catch
        {
            // 打开资源管理器失败不弹错
        }
    }

    /// <summary>生成误报反馈报告（只写本机 JSON，不自动上传）。</summary>
    private async void FeedbackSelectedButton_Click(object sender, RoutedEventArgs e)
    {
        var item = ViewModel.SelectedFinding;
        if (item is null)
        {
            return;
        }

        try
        {
            var report = FalsePositiveReport.Write(item.Source, item.IsQuarantined);
            var content = new StackPanel { Spacing = 8 };

            var intro = new TextBlock
            {
                Text = "报告只保存在本机，不会自动上传。可以把 JSON 文件发到 GitHub / Gitee Issue，或直接发给开发者。",
                TextWrapping = TextWrapping.Wrap,
                FontSize = 12.5
            };
            content.Children.Add(intro);

            content.Children.Add(new TextBlock
            {
                Text = report.Path,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11,
                TextWrapping = TextWrapping.Wrap,
                IsTextSelectionEnabled = true
            });

            var summaryBlock = new TextBlock
            {
                Text = report.Summary,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                IsTextSelectionEnabled = true
            };
            content.Children.Add(new ScrollViewer
            {
                MaxHeight = 190,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Content = summaryBlock
            });

            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = "已生成误报反馈报告",
                Content = content,
                PrimaryButtonText = "打开所在文件夹",
                SecondaryButtonText = "复制摘要",
                CloseButtonText = "关闭",
                DefaultButton = ContentDialogButton.Primary
            };

            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{report.Path}\"") { UseShellExecute = true });
            }
            else if (result == ContentDialogResult.Secondary)
            {
                var package = new DataPackage();
                package.SetText(report.Summary);
                Clipboard.SetContent(package);
            }
        }
        catch (Exception ex)
        {
            ViewModel.ReportError($"生成误报反馈报告失败：{ex.Message}");
        }
    }
    /// <summary>隔离属于不可逆操作：先过安全桌面人机验证。</summary>
    private async void QuarantineSelectedButton_Click(object sender, RoutedEventArgs e)
    {
        var item = ViewModel.SelectedFinding;
        if (item is null)
        {
            return;
        }

        var ok = await DangerActionGuard.ConfirmAsync(
            XamlRoot,
            "确认隔离这个文件？",
            $"将对 {item.FileName} 执行：加密存入隔离区 → 随机覆写原文件 → 删除原文件。\n这个动作可以把文件还原，但原位置的覆盖无法撤销。");

        if (!ok)
        {
            return;
        }

        ViewModel.QuarantineSelected();
    }

    /// <summary>提交样本到用户自己的 GitHub / Gitee 样本库（fork → 新分支 → 提交 → PR）。</summary>
    private async void UploadSelectedButton_Click(object sender, RoutedEventArgs e)
    {
        var item = ViewModel.SelectedFinding;
        if (item is null)
        {
            return;
        }

        await UploadSampleHelper.UploadFindingAsync(this, item);
    }

    /// <summary>信任区一旦加入就不再拦截，同样需要人工确认。</summary>
    private async void TrustSelectedButton_Click(object sender, RoutedEventArgs e)
    {
        var item = ViewModel.SelectedFinding;
        if (item is null)
        {
            return;
        }

        var hash = ShortHash(item.Sha256);
        var ok = await DangerActionGuard.ConfirmAsync(
            XamlRoot,
            "确认把这个文件加入信任区？",
            $"加入后，哈希为 {hash} 的文件都会被视为可信，不再触发隔离。\n只有确认来源可靠时才继续。");

        if (!ok)
        {
            return;
        }

        ViewModel.TrustSelected();
    }

    private static string ShortHash(string hash) =>
        string.IsNullOrEmpty(hash) ? "(未知)" : hash.Length <= 16 ? hash : hash[..16] + "…";
}