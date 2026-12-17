using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using WindGird.UI.Models;
using WindGird.UI.ViewModels;
using Windows.ApplicationModel.DataTransfer;

namespace WindGird.UI.Views;

public sealed partial class HistoryPage : Page
{
    public HistoryViewModel ViewModel { get; } = new();

    public HistoryPage()
    {
        InitializeComponent();
        Unloaded += (_, _) => ViewModel.Detach();
    }

    private HistoryEntry? Selected => HistoryList.SelectedItem as HistoryEntry;

    private void HistoryList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var has = Selected is not null;
        RescanButton.IsEnabled = has;
        CopyHashButton.IsEnabled = has && !string.IsNullOrEmpty(Selected?.Sha256);
        RevealButton.IsEnabled = has;
        DeleteButton.IsEnabled = has;
    }

    private void HistoryList_DoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        if (Selected is not null)
        {
            Rescan();
        }
    }

    private void RescanButton_Click(object sender, RoutedEventArgs e) => Rescan();

    private async void Rescan()
    {
        var entry = Selected;
        if (entry is null)
        {
            return;
        }

        if (!File.Exists(entry.FilePath))
        {
            ViewModel.ShowStatus($"文件已不存在：{entry.FilePath}");
            return;
        }

        // 交给主窗口：切到扫描页并立刻开始
        await App.MainWindow.NavigateToScanAsync(entry.FilePath);
    }

    private void CopyHashButton_Click(object sender, RoutedEventArgs e)
    {
        var entry = Selected;
        if (entry is null || string.IsNullOrEmpty(entry.Sha256))
        {
            return;
        }

        var package = new DataPackage();
        package.SetText(entry.Sha256);
        Clipboard.SetContent(package);
        ViewModel.ShowStatus("SHA-256 已复制到剪贴板。");
    }

    private void RevealButton_Click(object sender, RoutedEventArgs e)
    {
        var entry = Selected;
        if (entry is null)
        {
            return;
        }

        try
        {
            if (File.Exists(entry.FilePath))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{entry.FilePath}\"") { UseShellExecute = true });
            }
            else
            {
                var folder = Path.GetDirectoryName(entry.FilePath);
                if (!string.IsNullOrEmpty(folder) && Directory.Exists(folder))
                {
                    Process.Start(new ProcessStartInfo("explorer.exe", $"\"{folder}\"") { UseShellExecute = true });
                }
                else
                {
                    ViewModel.ShowStatus("文件和所在目录都不存在了。");
                }
            }
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"打开位置失败：{ex.Message}");
        }
    }

    private void DeleteButton_Click(object sender, RoutedEventArgs e)
    {
        var entry = Selected;
        if (entry is null)
        {
            return;
        }

        ViewModel.Remove(entry);
        ViewModel.ShowStatus($"已删除记录：{entry.FileName}");
    }

    private void ExportButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (!ViewModel.HasEntries)
            {
                ViewModel.ShowStatus("没有可导出的记录。");
                return;
            }

            var path = ViewModel.Export();
            ViewModel.ShowStatus($"已导出到 {path}");
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"导出失败：{ex.Message}");
        }
    }

    private async void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        if (!ViewModel.HasEntries)
        {
            return;
        }

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "清空扫描历史？",
            Content = $"将删除全部 {ViewModel.Entries.Count} 条记录，此操作不可撤销（不影响文件本身）。",
            PrimaryButtonText = "清空",
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Close
        };

        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            ViewModel.ClearAll();
            ViewModel.ShowStatus("扫描历史已清空。");
        }
    }
}
