using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WindGird.UI.Services;
using WindGird.UI.Services.Security;
using WindGird.UI.ViewModels;

namespace WindGird.UI.Views;

public sealed partial class QuarantinePage : Page
{
    public QuarantineViewModel ViewModel { get; } = new();

    public QuarantinePage()
    {
        InitializeComponent();
        ViewModel.Reload();
    }

    private async void UploadButton_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not string id || string.IsNullOrEmpty(id))
        {
            return;
        }

        await UploadSampleHelper.UploadQuarantineAsync(this, id);
    }

    private async void RestoreButton_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not string id || string.IsNullOrEmpty(id))
        {
            return;
        }

        var ok = await DangerActionGuard.ConfirmAsync(
            XamlRoot,
            "确认还原这个文件？",
            "还原会把文件解密后写回原路径；如果原位置已有同名文件，会生成一个带「已还原」后缀的副本。\n被还原的文件重新具备执行能力，请确认你确实要恢复它。");

        if (!ok)
        {
            return;
        }

        try
        {
            var target = QuarantineStore.Restore(id, out var restoredPath);
            AuditLog.Write("quarantine", "restore", true, restoredPath);
            ViewModel.Reload();
            ViewModel.ShowStatus($"已还原到：{restoredPath}", false);
        }
        catch (Exception ex)
        {
            AuditLog.Write("quarantine", "restore", false, ex.Message);
            ViewModel.ShowStatus($"还原失败：{ex.Message}", true);
        }
    }

    private async void DeleteButton_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not string id || string.IsNullOrEmpty(id))
        {
            return;
        }

        var ok = await DangerActionGuard.ConfirmAsync(
            XamlRoot,
            "确认永久删除？",
            "删除会把隔离区里的密文一并抹掉，之后无法还原。");

        if (!ok)
        {
            return;
        }

        try
        {
            QuarantineStore.Delete(id);
            AuditLog.Write("quarantine", "delete", true, id);
            ViewModel.Reload();
            ViewModel.ShowStatus("已删除隔离条目。", false);
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"删除失败：{ex.Message}", true);
        }
    }

    private async void PurgeAllButton_Click(object sender, RoutedEventArgs e)
    {
        if (!ViewModel.HasEntries)
        {
            ViewModel.ShowStatus("隔离区已经是空的。", false);
            return;
        }

        var ok = await DangerActionGuard.ConfirmAsync(
            XamlRoot,
            "确认清空整个隔离区？",
            $"将永久删除 {ViewModel.Entries.Count} 个隔离文件，全部无法再还原。");

        if (!ok)
        {
            return;
        }

        try
        {
            QuarantineStore.PurgeAll();
            AuditLog.Write("quarantine", "purge-all", true, string.Empty);
            ViewModel.Reload();
            ViewModel.ShowStatus("隔离区已清空。", false);
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"清空失败：{ex.Message}", true);
        }
    }

    private void OpenFolderButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = QuarantineStore.Root,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatus($"打开目录失败：{ex.Message}", true);
        }
    }
}