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

    private UpdateRelease? _pendingUpdate;
    private CancellationTokenSource? _updateCts;
    private bool _checkingUpdate;
    private bool _installingUpdate;
    private bool _preferGitHubOnce;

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

    // ================= OTA 热更新 =================

    private async void CheckUpdate_Click(object sender, RoutedEventArgs e) => await CheckForUpdatesAsync();

    private async void SwitchChannel_Click(object sender, RoutedEventArgs e)
    {
        if (_checkingUpdate || _installingUpdate)
        {
            return;
        }

        _preferGitHubOnce = true;
        UpdateStatusText.Text = "已切换到 GitHub 备选通道（仅本次生效，之后自动恢复 Gitee）…";
        await CheckForUpdatesAsync();
    }

    private async Task CheckForUpdatesAsync()
    {
        if (_checkingUpdate || _installingUpdate)
        {
            return;
        }

        // 备选通道只消费一次：本次检查/下载完成后，后续检查立即恢复默认的 Gitee。
        var preferGitHub = _preferGitHubOnce;
        _preferGitHubOnce = false;

        _checkingUpdate = true;
        CheckUpdateButton.IsEnabled = false;
        SwitchChannelButton.IsEnabled = false;
        UpdateActionPanel.Visibility = Visibility.Collapsed;
        UpdateProgress.Visibility = Visibility.Collapsed;
        UpdateProgress.Value = 0;
        _pendingUpdate = null;
        UpdateStatusText.Text = "正在检查更新…";
        var autoInstall = false;

        try
        {
            var result = await UpdateService.CheckAsync(preferGitHubOnce: preferGitHub);
            if (!result.HasUpdate || result.Release is null)
            {
                var channelNote = preferGitHub ? "，本次已走 GitHub 备选通道，下次恢复 Gitee" : string.Empty;
                var source = string.IsNullOrWhiteSpace(result.Source) ? "Gitee / GitHub" : result.Source;
                var detail = string.IsNullOrWhiteSpace(result.SourceDetail) ? string.Empty : $"（{result.SourceDetail}）";
                UpdateStatusText.Text = $"已是最新版本 v{UpdateService.CurrentVersionText} · 检查源：{source}{detail}{channelNote}。";
                return;
            }

            _pendingUpdate = result.Release;
            var sourceNote = preferGitHub && string.Equals(_pendingUpdate.Source, "GitHub", StringComparison.OrdinalIgnoreCase)
                ? "，GitHub 备选通道仅本次生效"
                : string.Empty;
            UpdateStatusText.Text = $"发现新版本 v{_pendingUpdate.VersionText}（当前 v{UpdateService.CurrentVersionText}，来源：{_pendingUpdate.Source}{sourceNote}）";
            var notes = string.IsNullOrWhiteSpace(_pendingUpdate.Notes)
                ? "（该版本未提供更新说明）"
                : _pendingUpdate.Notes.Trim();
            if (notes.Length > 520)
            {
                notes = notes[..520] + "…";
            }
            UpdateReleaseText.Text = "更新说明：" + notes;
            UpdateActionPanel.Visibility = Visibility.Visible;
            AuditLog.Write("update", "check", true, $"available={_pendingUpdate.VersionText} source={_pendingUpdate.Source}");
            // 手动点“检查更新”发现新版本时，若策略为自动更新则立即开始下载安装，不再等下一轮 5 分钟定时检查。
            autoInstall = UpdateService.CurrentMode == UpdateService.ModeAuto;
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = "检查更新失败：" + ex.Message;
            AuditLog.Write("update", "check-failed", false, ex.Message);
        }
        finally
        {
            _checkingUpdate = false;
            CheckUpdateButton.IsEnabled = true;
            SwitchChannelButton.IsEnabled = true;
        }

        if (autoInstall && _pendingUpdate is not null)
        {
            // 手动检查触发安装前先标记自动动作，避免后台 5 分钟循环同时再拉一次安装。
            try { UpdateService.MarkAutoAction(_pendingUpdate.VersionText, "auto"); } catch { }
            UpdateStatusText.Text += " · 自动更新策略已触发，正在准备下载安装…";
            await InstallPendingUpdateAsync(skipConfirm: true);
        }
    }

    private async void InstallUpdate_Click(object sender, RoutedEventArgs e) => await InstallPendingUpdateAsync();

    private async Task InstallPendingUpdateAsync(bool skipConfirm = false)
    {
        if (_pendingUpdate is null || _installingUpdate || _checkingUpdate)
        {
            return;
        }

        var release = _pendingUpdate;
        if (!skipConfirm)
        {
            var dialog = new ContentDialog
            {
                Title = $"安装 WindGird Plus 更新 v{release.VersionText}",
                Content = "将下载标准版更新包（约 90 MB），校验 WindGird 发布证书的 Authenticode 签名后，启动静默安装覆盖当前目录。\n\n"
                          + "安装过程中当前 WindGird 会退出，完成后自动重新启动。系统会弹出 UAC 管理员授权窗口；如果取消授权，更新不会执行。",
                PrimaryButtonText = "下载并安装",
                CloseButtonText = "取消",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = XamlRoot
            };
            if (await dialog.ShowAsync() != ContentDialogResult.Primary)
            {
                return;
            }
        }

        _installingUpdate = true;
        _updateCts = new CancellationTokenSource();
        CheckUpdateButton.IsEnabled = false;
        SwitchChannelButton.IsEnabled = false;
        InstallUpdateButton.IsEnabled = false;
        CancelUpdateButton.Visibility = Visibility.Visible;
        UpdateProgress.Visibility = Visibility.Visible;
        UpdateProgress.Value = 0;

        try
        {
            var progress = new Progress<UpdateDownloadProgress>(p =>
            {
                UpdateProgress.Value = Math.Clamp(p.Percent, 0, 100);
                var size = p.Total > 0
                    ? $"{p.Downloaded / 1048576.0:0.0} / {p.Total / 1048576.0:0.0} MB"
                    : $"{p.Downloaded / 1048576.0:0.0} MB";
                UpdateStatusText.Text = $"{p.Phase} {p.Percent:0.0}%（{size}）";
            });

            var installerPath = await UpdateService.DownloadAsync(release, progress, _updateCts.Token);
            UpdateProgress.Value = 100;
            UpdateStatusText.Text = "更新包签名校验通过，正在启动安装程序（请在 UAC 窗口选择“是”）…";
            UpdateService.ApplyUpdate(installerPath);

            // 给安装引导器留出启动时间，然后正常退出当前实例，由静默安装覆盖文件并重新拉起。
            await Task.Delay(900);
            App.ExitForUpdate();
        }
        catch (OperationCanceledException)
        {
            UpdateStatusText.Text = "已取消下载更新。";
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            UpdateStatusText.Text = "已取消管理员授权，更新未执行。";
            AuditLog.Write("update", "uac-cancelled", true, release.VersionText);
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = "更新失败：" + ex.Message;
            AuditLog.Write("update", "failed", false, ex.Message);
        }
        finally
        {
            _installingUpdate = false;
            _updateCts?.Dispose();
            _updateCts = null;
            CheckUpdateButton.IsEnabled = true;
            SwitchChannelButton.IsEnabled = true;
            InstallUpdateButton.IsEnabled = true;
            CancelUpdateButton.Visibility = Visibility.Collapsed;
        }
    }

    private void CancelUpdate_Click(object sender, RoutedEventArgs e)
    {
        try { _updateCts?.Cancel(); }
        catch { }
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

    private void OpenEdgeExtensionFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Services.Browser.EdgeBridgeServer.DeployExtensionFiles();
            var dir = Path.Combine(AppSettings.DataDirectory, "EdgeExtension");
            Directory.CreateDirectory(dir);
            Process.Start(new ProcessStartInfo { FileName = dir, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatusForError($"打开扩展目录失败：{ex.Message}");
        }
    }

    private async void InstallEdgeExtension_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var ok = await Task.Run(() => Services.Browser.EdgeAutoInstaller.EnsureInstalled(true));
            ViewModel.RefreshOneSyncStatus();
            await new ContentDialog
            {
                Title = ok ? "Edge 扩展已自动部署" : "Edge 扩展需要手动兜底",
                Content = Services.Browser.EdgeAutoInstaller.LastStatus +
                          "\n\n如果 Edge 重启后仍未出现扩展，请点「打开 Edge 扩展页」并开启开发人员模式，再加载扩展目录。",
                CloseButtonText = "知道了",
                XamlRoot = XamlRoot
            }.ShowAsync();
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatusForError($"自动部署 Edge 扩展失败：{ex.Message}");
        }
    }

    private void OpenRecordingsFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var dir = Services.Recording.ProtectionRecorder.RecordingDirectory;
            Directory.CreateDirectory(dir);
            Process.Start(new ProcessStartInfo { FileName = dir, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ViewModel.ShowStatusForError($"打开录像目录失败：{ex.Message}");
        }
    }

    private void OpenEdgeExtensionsPage_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = "edge://extensions", UseShellExecute = true });
        }
        catch
        {
            try
            {
                Process.Start(new ProcessStartInfo { FileName = "msedge.exe", Arguments = "edge://extensions", UseShellExecute = true });
            }
            catch (Exception ex)
            {
                ViewModel.ShowStatusForError($"打开 Edge 扩展页失败：{ex.Message}");
            }
        }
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



