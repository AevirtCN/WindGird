using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using WindGird.UI.Services;
using WindGird.UI.Services.Realtime;
using WindGird.UI.Services.Security;
using WindGird.UI.Services.Tray;
using WindGird.UI.Views;

namespace WindGird.UI;

public sealed partial class MainWindow : Window
{
    private bool _closeVerified;
    private bool _exitInProgress;

    public MainWindow()
    {
        InitializeComponent();

        Title = "WindGird Plus";
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1080, 720));
        TrySetWindowIcon();

        // V1.1 全局液态玻璃：WinUI 主窗口套用 Acrylic 系统背景，配合 WPF 弹窗/OOBE 的玻璃层
        try
        {
            if (AppSettings.Current.LiquidGlassEnabled)
            {
                SystemBackdrop = new Microsoft.UI.Xaml.Media.DesktopAcrylicBackdrop();
                RootGrid.Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Transparent);
            }
        }
        catch
        {
            // 不支持 DesktopAcrylicBackdrop 的旧系统保持默认背景
        }

        ApplyTheme();

        AppWindow.Closing += OnAppWindowClosing;
    }

    /// <summary>标题栏 / 任务栏 / Alt-Tab 图标。未打包应用 SetIcon 传 .ico 绝对路径。</summary>
    private void TrySetWindowIcon()
    {
        try
        {
            var ico = System.IO.Path.Combine(AppContext.BaseDirectory, "Assets", "WindGird.ico");
            if (System.IO.File.Exists(ico))
            {
                AppWindow.SetIcon(ico);
            }
        }
        catch
        {
            // 图标只是外观，失败不影响启动
        }
    }

    /// <summary>主题只在启动时套一次；设置页已注明修改后需重启。</summary>
    private void ApplyTheme()
    {
        RootGrid.RequestedTheme = AppSettings.Current.Theme switch
        {
            "Light" => ElementTheme.Light,
            "Dark" => ElementTheme.Dark,
            _ => ElementTheme.Default
        };
    }

    private void Nav_Loaded(object sender, RoutedEventArgs e)
    {
        // 默认首页是概览；带命令行路径启动时才直接落到扫描页
        Nav.SelectedItem = App.PendingScanPath is { Length: > 0 } ? ScanItem : OverviewItem;

        // 从资源管理器右键 / 命令行带进来的路径：等这一帧布局落定再交给扫描页，
        // 免得页面实例还没建出来就调用（会静默什么都不做）。
        if (App.PendingScanPath is { Length: > 0 } pending)
        {
            App.PendingScanPath = null;
            DispatcherQueue.TryEnqueue(async () =>
            {
                try
                {
                    await NavigateToScanAsync(pending);
                }
                catch (Exception ex)
                {
                    AuditLog.Write("scan", "startup-arg-failed", false, ex.Message);
                }
            });
        }
    }

    private void Nav_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is not NavigationViewItem item)
        {
            return;
        }

        Type? page = (item.Tag as string) switch
        {
            "overview" => typeof(OverviewPage),
            "scan" => typeof(ScanPage),
            "quarantine" => typeof(QuarantinePage),
            "trust" => typeof(TrustPage),
            "history" => typeof(HistoryPage),
            "settings" => typeof(SettingsPage),
            _ => null
        };

        if (page is not null && ContentFrame.CurrentSourcePageType != page)
        {
            ContentFrame.Navigate(page);
        }
    }

    /// <summary>按导航标签切换到指定页（概览页快捷入口用）。</summary>
    public void NavigateTo(string tag)
    {
        foreach (var obj in Nav.MenuItems.Concat(Nav.FooterMenuItems))
        {
            if (obj is NavigationViewItem item && string.Equals(item.Tag as string, tag, StringComparison.Ordinal))
            {
                Nav.SelectedItem = item;
                return;
            }
        }
    }

    /// <summary>切到扫描页并预选扫描模式（0 智能 / 1 全盘 / 2 分区 / 3 自定义），不自动开始。</summary>
    public async Task NavigateToScanMode(int modeIndex)
    {
        Nav.SelectedItem = ScanItem;

        for (var i = 0; i < 40; i++)
        {
            if (ContentFrame.Content is ScanPage page)
            {
                page.PrepareMode(modeIndex);
                return;
            }

            await Task.Delay(25);
        }
    }

    /// <summary>历史页“重新扫描”/ 右键菜单：切到扫描页并把路径交给它。</summary>
    public async Task NavigateToScanAsync(string path)
    {
        Nav.SelectedItem = ScanItem;

        // 若原本就在扫描页，SelectedItem 赋值不会触发导航，直接复用当前页面实例；
        // 否则等页面实例真正建出来（最多约 1 秒）再交路径，避免调用落空。
        for (var i = 0; i < 40; i++)
        {
            if (ContentFrame.Content is ScanPage page)
            {
                await page.StartScanAsync(path);
                return;
            }

            await Task.Delay(25);
        }

        AuditLog.Write("scan", "navigate-timeout", false, path);
    }

    // ================= 托盘 =================

    /// <summary>从托盘恢复窗口：显示 + 前置 + 激活。</summary>
    public void RestoreFromTray()
    {
        try
        {
            AppWindow.Show();
            Activate();
        }
        catch
        {
            // 窗口已销毁时忽略
        }
    }

    /// <summary>把窗口收回托盘（主程序继续在后台运行）。</summary>
    public void HideToTray()
    {
        try
        {
            AppWindow.Hide();
        }
        catch
        {
            // 忽略
        }
    }

    /// <summary>真正退出：先过人工验证，再拆托盘、退出进程。托盘菜单与“退出”导航项都走这里。</summary>
    public async Task RequestExitAsync()
    {
        if (_exitInProgress)
        {
            return;
        }

        _exitInProgress = true;
        try
        {
            var ok = await DangerActionGuard.ConfirmAsync(
                ContentFrame.XamlRoot,
                "确认退出 WindGird？",
                "退出后实时防护、隔离区与信任区都会停止工作，直到你重新启动程序。\n只是想收起窗口的话，直接关窗口即可——程序会留在任务栏托盘里继续运行。");

            if (!ok)
            {
                return;
            }

            _closeVerified = true;
            AuditLog.Write("app", "exit", true, "verified");
            RealtimeGuard.Instance.Stop();
            TrayLifecycle.Dispose();
            Application.Current.Exit();
        }
        finally
        {
            _exitInProgress = false;
        }
    }

    // ================= 关闭窗口 = 收进托盘 =================

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_closeVerified)
        {
            return;
        }

        // 窗口关闭不再等于退出进程：拦下这次关闭，把窗口藏到托盘，防护继续跑。
        args.Cancel = true;
        HideToTray();
        AuditLog.Write("app", "minimize-to-tray", true, "window closed by user");
    }

    private void ExitItem_Tapped(object sender, TappedRoutedEventArgs e) => _ = RequestExitAsync();
}

/// <summary>托盘实例的持有者：App 创建，退出时由主窗口释放。</summary>
internal static class TrayLifecycle
{
    private static TrayIcon? _current;

    public static void Attach(TrayIcon tray) => _current = tray;

    /// <summary>实时防护命中时弹气泡；托盘还没建好就静默跳过。</summary>
    public static void Balloon(string title, string body, bool warning = true) =>
        _current?.ShowBalloon(title, body, warning);

    public static void SetTooltip(string tip) => _current?.SetTooltip(tip);

    public static void Dispose()
    {
        _current?.Dispose();
        _current = null;
    }
}
