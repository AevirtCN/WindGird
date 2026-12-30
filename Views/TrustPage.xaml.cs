using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using System.ComponentModel;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using WindGird.UI.Services;
using WindGird.UI.Services.Security;
using WindGird.UI.ViewModels;

namespace WindGird.UI.Views;

public sealed partial class TrustPage : Page
{
    public TrustViewModel ViewModel { get; } = new();

    public TrustPage()
    {
        InitializeComponent();
        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        Unloaded += (_, _) => ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
        ViewModel.Reload();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(TrustViewModel.StatusIsError))
        {
            StatusBar.Severity = ViewModel.StatusIsError ? InfoBarSeverity.Error : InfoBarSeverity.Success;
        }
    }

    private async void RemoveButton_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not string sha || string.IsNullOrEmpty(sha))
        {
            return;
        }

        var ok = await DangerActionGuard.ConfirmAsync(
            XamlRoot,
            "确认从信任区移除？",
            "移除后，这个哈希的文件会重新参与正常的恶意性判定。");

        if (!ok)
        {
            return;
        }

        try
        {
            TrustStore.Remove(sha);
            AuditLog.Write("trust", "remove", true, sha);
            ViewModel.Reload();
            ViewModel.ShowStatus("已从信任区移除。", false);
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"移除失败：{ex.Message}", true);
        }
    }

    private async void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel.IsEmpty)
        {
            ViewModel.ShowStatus("信任区已经是空的。", false);
            return;
        }

        var ok = await DangerActionGuard.ConfirmAsync(
            XamlRoot,
            "确认清空信任区？",
            $"将移除全部 {ViewModel.Entries.Count} 条信任记录，之后这些文件会重新按恶意性判定。");

        if (!ok)
        {
            return;
        }

        try
        {
            TrustStore.Clear();
            AuditLog.Write("trust", "clear", true, string.Empty);
            ViewModel.Reload();
            ViewModel.ShowStatus("信任区已清空。", false);
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"清空失败：{ex.Message}", true);
        }
    }

    private async void AddFileButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            var paths = NativeFileDialog.PickFiles(hwnd, "选择要信任的本地文件（可多选）", "所有文件", "*.*");
            if (paths.Length == 0)
            {
                return;
            }

            await AddTrustedFilesAsync(paths, "手动信任");
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"操作失败：{ex.Message}", true);
        }
    }

    private void Page_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = "松手添加到信任区";
            e.DragUIOverride.IsCaptionVisible = true;
        }
        else
        {
            e.AcceptedOperation = DataPackageOperation.None;
        }
    }

    private async void Page_Drop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            return;
        }

        try
        {
            var items = await e.DataView.GetStorageItemsAsync();
            var paths = items.OfType<IStorageFile>()
                .Select(f => f.Path)
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .ToArray();
            if (paths.Length == 0)
            {
                ViewModel.ShowStatus("拖入的内容里没有可信任的文件。", true);
                return;
            }

            await AddTrustedFilesAsync(paths, "拖放信任");
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"读取拖入文件失败：{ex.Message}", true);
        }
    }

    private async Task AddTrustedFilesAsync(IReadOnlyList<string> inputPaths, string note)
    {
        var paths = inputPaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (paths.Count == 0)
        {
            return;
        }

        var missing = paths.Where(p => !File.Exists(p)).ToList();
        paths.RemoveAll(p => !File.Exists(p));
        if (paths.Count == 0)
        {
            ViewModel.ShowStatus("选择的文件不存在或已被移动。", true);
            return;
        }

        var hashes = await Task.Run(() =>
        {
            var list = new List<(string Path, string Name, string Sha)>();
            foreach (var path in paths)
            {
                list.Add((path, Path.GetFileName(path), TrustStore.ComputeSha256File(path)));
            }

            return list;
        });

        var preview = string.Join("\n", hashes.Take(5).Select(x => $"· {x.Name}　{x.Sha[..16]}…"));
        if (hashes.Count > 5)
        {
            preview += $"\n… 以及另外 {hashes.Count - 5} 个文件";
        }

        var ok = await DangerActionGuard.ConfirmAsync(
            XamlRoot,
            hashes.Count == 1 ? "确认信任这个文件？" : $"确认信任这 {hashes.Count} 个文件？",
            $"{preview}\n\n加入后这些文件的哈希会被直接放行，不再触发隔离；文件内容一旦变化，哈希不同将自动失效。");
        if (!ok)
        {
            return;
        }

        var added = 0;
        var existed = 0;
        foreach (var item in hashes)
        {
            var before = TrustStore.Entries.Count;
            TrustStore.Add(item.Sha, item.Path, item.Name, 0d, note);
            if (TrustStore.Entries.Count > before)
            {
                added++;
            }
            else
            {
                existed++;
            }

            AuditLog.Write("trust", "add", true, item.Path);
        }

        ViewModel.Reload();
        var message = $"已信任 {added} 个文件";
        if (existed > 0)
        {
            message += $"（{existed} 个此前已在信任区）";
        }
        if (missing.Count > 0)
        {
            message += $"；跳过 {missing.Count} 个不存在的路径";
        }
        ViewModel.ShowStatus(message + "。", false);
    }
}