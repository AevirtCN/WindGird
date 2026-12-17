using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WindGird.UI.Services;
using WindGird.UI.Services.Security;
using WindGird.UI.ViewModels;

namespace WindGird.UI.Views;

public sealed partial class SettingsPage : Page
{
    public SettingsViewModel ViewModel { get; } = new();

    public SettingsPage()
    {
        InitializeComponent();
        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        Unloaded += (_, _) => ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
        ViewModel.RefreshSecurityInfo();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SettingsViewModel.StatusIsError))
        {
            StatusBar.Severity = ViewModel.StatusIsError ? InfoBarSeverity.Error : InfoBarSeverity.Success;
        }
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e) => ViewModel.Save();

    private async void SelfTestButton_Click(object sender, RoutedEventArgs e) => await ViewModel.RunSelfTestAsync();

    private void ResetButton_Click(object sender, RoutedEventArgs e) => ViewModel.ResetDefaults();

    private async void OpenOobeButton_Click(object sender, RoutedEventArgs e)
    {
        var completed = await App.RunOobeAsync();
        if (completed)
        {
            ViewModel.Load();
            ViewModel.RefreshSecurityInfo();
            ViewModel.RefreshRealtimeDetail();
            AccountPanel.ReloadFromSettings();
            ViewModel.ShowStatusInfo("首次引导已完成，配置已保存。");
        }
    }

    private void OpenDataFolder_Click(object sender, RoutedEventArgs e)
    {
        var dir = AppSettings.DataDirectory;

        try
        {
            Directory.CreateDirectory(dir);
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatusForError($"打开目录失败：{ex.Message}");
        }
    }

    private void SignerTrust_Toggled(object sender, RoutedEventArgs e)
    {
        // 开关一拨就落盘并立即生效，不需要点保存
        ViewModel.ApplySignerTrust();
    }

    private void ShellMenuButton_Click(object sender, RoutedEventArgs e) => ViewModel.ToggleShellMenu();

    private async void VerifySigner_Click(object sender, RoutedEventArgs e)
    {
        // 重新校验"本程序自身"的签名：签名有效 + 指纹匹配才算通过
        var pin = AppSettings.Current.TrustedPublisherThumbprint;
        var self = Path.Combine(AppContext.BaseDirectory, "WindGird.dll");
        var info = AuthenticodeTrust.Describe(self, pin);

        ViewModel.RefreshSignerTrustDetail();
        AuditLog.Write("trust", "self-check", info.Pinned,
            $"self={self} signed={info.Signed} pinned={info.Pinned} thumb={info.Thumbprint}");

        var message = !info.Signed
            ? "未检测到签名，或签名已失效。"
            : info.Pinned
                ? $"签名有效，指纹匹配。\n{info.Subject}\n{info.Thumbprint}"
                : $"签名有效，但指纹不匹配（可能被人替换过证书）。\n实际：{info.Subject}\n{info.Thumbprint}";

        var dialog = new ContentDialog
        {
            Title = info.Pinned ? "本程序签名校验通过" : "本程序签名校验未通过",
            Content = message,
            CloseButtonText = "知道了",
            XamlRoot = XamlRoot
        };
        await dialog.ShowAsync();
    }
    private void RefreshSecurity_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.RefreshSecurityInfo();
        ViewModel.RefreshRealtimeDetail();
    }

    /// <summary>校验审计链：逐条比对 prev 是否等于上一条的 hash，断在哪一行直接说出来。</summary>
    private async void VerifyAudit_Click(object sender, RoutedEventArgs e)
    {
        var (ok, lines, brokenLine, detail) = AuditLog.VerifyLinks();

        ViewModel.RefreshSecurityInfo();

        var dialog = new ContentDialog
        {
            Title = ok ? "审计链完整" : "审计链发现问题",
            Content = ok
                ? detail + "\n\n说明：这只能证明“没有中间记录被删掉或调换顺序”，不能证明整份日志没有被重造。"
                : $"{detail}\n\n（第 {brokenLine} 行，共 {lines} 条）",
            CloseButtonText = "知道了",
            XamlRoot = XamlRoot
        };

        await dialog.ShowAsync();
    }

    private async void UninstallButton_Click(object sender, RoutedEventArgs e)
    {
        var script = Path.Combine(AppContext.BaseDirectory, "Assets", "uninstall.ps1");
        if (!File.Exists(script))
        {
            ViewModel.ShowStatusForError($"找不到卸载程序：{script}");
            return;
        }

        var dialog = new ContentDialog
        {
            Title = "卸载 WindGird Plus",
            Content = "接下来会打开卸载确认窗口，并请求管理员权限来移除根证书、系统卸载项与安装目录。\n\n确认后正在运行的 WindGird 会被关闭。",
            PrimaryButtonText = "打开卸载程序",
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        try
        {
            var ps = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                "WindowsPowerShell", "v1.0", "powershell.exe");
            if (!File.Exists(ps))
            {
                ps = "powershell.exe";
            }

            var targetDir = AppContext.BaseDirectory.TrimEnd('\\');
            var args = $"-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{script}\" -TargetDir \"{targetDir}\"";
            Process.Start(new ProcessStartInfo(ps, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true
            });
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatusForError($"启动卸载程序失败：{ex.Message}");
        }
    }

    private void OpenQuarantineFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(QuarantineStore.Root);
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{QuarantineStore.Root}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatusForError($"打开隔离区目录失败：{ex.Message}");
        }
    }
}



