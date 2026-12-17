using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage;
using Windows.Storage.Pickers;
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
        ViewModel.Reload();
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
            var picker = new FileOpenPicker
            {
                ViewMode = PickerViewMode.List,
                SuggestedStartLocation = PickerLocationId.Downloads
            };
            picker.FileTypeFilter.Add("*");

            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);

            var file = await picker.PickSingleFileAsync();
            if (file is null)
            {
                return;
            }

            var sha = TrustStore.ComputeSha256File(file.Path);

            var ok = await DangerActionGuard.ConfirmAsync(
                XamlRoot,
                "确认信任这个文件？",
                $"文件：{file.Name}\nSHA-256：{sha[..16]}…\n加入后它的哈希会被直接放行，不再触发隔离。");

            if (!ok)
            {
                return;
            }

            TrustStore.Add(sha, file.Path, file.Name, 0d, "手动信任");
            AuditLog.Write("trust", "add", true, file.Path);
            ViewModel.Reload();
            ViewModel.ShowStatus($"已信任：{file.Name}", false);
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"操作失败：{ex.Message}", true);
        }
    }
}