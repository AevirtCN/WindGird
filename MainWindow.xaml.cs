using System.Numerics;
using Microsoft.UI.Composition;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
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
    private GlassBackdrop? _glass;
    private SpriteVisual? _glowVisual;
    private DispatcherQueueTimer? _glowTimer;
    private Vector2 _glowPos;
    private Vector2 _glowTarget;
    private bool _pointerActive;
    private double _glowPhase;

    public MainWindow()
    {
        InitializeComponent();

        Title = "WindGird 27H2";
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1080, 720));
        TrySetWindowIcon();

        // V1.3.1 玻璃规范：
        // · 窗口底层是 80% 不透明白色玻璃（深色主题为 80% 深色玻璃），叠在系统桌面模糊上，
        //   保证深色壁纸下文字清晰可读；
        // · 按钮、卡片与面板只保留 1% 白色磨砂，圆角 12px（见 App.xaml）。
        var dark = ResolveDarkTheme();
        RootGrid.Background = new SolidColorBrush(GlassBackdrop.SurfaceColor(dark, GlassTheme.BackgroundOpacity));
        RootGrid.ActualThemeChanged += (_, _) =>
        {
            RootGrid.Background = new SolidColorBrush(GlassBackdrop.SurfaceColor(
                RootGrid.ActualTheme == ElementTheme.Dark, GlassTheme.BackgroundOpacity));
        };
        Nav.Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent);
        ContentFrame.Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent);
        ContentFrame.Navigated += (_, _) =>
        {
            // 新页面首次布局完成后再套用当前圆角设置，保证导航切换后也保持一致。
            DispatcherQueue.TryEnqueue(() => GlassTheme.ApplyToTree(RootGrid));
        };
        GlassTheme.Changed += OnGlassThemeChanged;
        GlassTheme.FrostChanged += OnGlassFrostChanged;
        _appliedBackgroundOpacity = GlassTheme.BackgroundOpacity;
        _glassEnabledApplied = AppSettings.Current.LiquidGlassEnabled;
        _appliedGlassRadius = GlassTheme.GlassCornerRadius;
        _appliedOtherRadius = GlassTheme.OtherCornerRadius;
        _glassDark = dark;

        if (AppSettings.Current.LiquidGlassEnabled)
        {
            _glass = GlassBackdrop.Apply(this, dark);
        }

        SetupDynamicHighlight(dark);
        ApplyTheme();
        TrySetupGlassTitleBar(dark);
        RootGrid.Loaded += (_, _) => GlassTheme.ApplyToTree(RootGrid);

        AppWindow.Closing += OnAppWindowClosing;
        Closed += (_, _) =>
        {
            GlassTheme.Changed -= OnGlassThemeChanged;
            GlassTheme.FrostChanged -= OnGlassFrostChanged;
            _glowTimer?.Stop();
            _glass?.Dispose();
            _glass = null;
        };
    }

    private bool _glassDark;
    private bool _glassEnabledApplied = true;
    private double _appliedBackgroundOpacity;
    private double _appliedGlassRadius;
    private double _appliedOtherRadius;

    private void OnGlassThemeChanged()
    {
        try
        {
            var wantGlass = AppSettings.Current.LiquidGlassEnabled;
            if (wantGlass && _glass is null)
            {
                _glass = GlassBackdrop.Apply(this, RootGrid.ActualTheme == ElementTheme.Dark);
            }
            else if (!wantGlass && _glass is not null)
            {
                _glass.Dispose();
                _glass = null;
            }

            if (Math.Abs(_appliedBackgroundOpacity - GlassTheme.BackgroundOpacity) > 0.01 ||
                _glassEnabledApplied != wantGlass)
            {
                _appliedBackgroundOpacity = GlassTheme.BackgroundOpacity;
                _glassEnabledApplied = wantGlass;
                var dark = RootGrid.ActualTheme == ElementTheme.Dark;
                RootGrid.Background = new SolidColorBrush(GlassBackdrop.SurfaceColor(
                    dark, wantGlass ? _appliedBackgroundOpacity : 100));
            }

            // 只有圆角发生变化时才遍历可视树；只拖玻璃透明度时资源画刷会原地更新，不再整树重设圆角。
            if (Math.Abs(_appliedGlassRadius - GlassTheme.GlassCornerRadius) > 0.01 ||
                Math.Abs(_appliedOtherRadius - GlassTheme.OtherCornerRadius) > 0.01)
            {
                _appliedGlassRadius = GlassTheme.GlassCornerRadius;
                _appliedOtherRadius = GlassTheme.OtherCornerRadius;
                GlassTheme.ApplyToTree(RootGrid);
            }
        }
        catch
        {
            // 忽略实时刷新中的临时异常
        }
    }

    private void OnGlassFrostChanged()
    {
        try { _glass?.UpdateFrost(); } catch { }
    }

    private static bool ResolveDarkTheme()
    {
        var theme = AppSettings.Current.Theme;
        if (string.Equals(theme, "Dark", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (string.Equals(theme, "Light", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        return Application.Current?.RequestedTheme == ApplicationTheme.Dark;
    }
    /// <summary>
    /// 把系统白色标题栏扩展为应用内容：只保留透明的拖拽区与右上角系统按钮，
    /// 让标题栏和整个窗口共享同一层 5% 磨砂玻璃，不再出现白色外框。
    /// </summary>
    private void TrySetupGlassTitleBar(bool dark)
    {
        try
        {
            ExtendsContentIntoTitleBar = true;
            SetTitleBar(AppTitleBar);

            try
            {
                var tb = AppWindow.TitleBar;
                var clear = Windows.UI.Color.FromArgb(0, 0, 0, 0);
                var fg = dark
                    ? Windows.UI.Color.FromArgb(255, 236, 240, 246)
                    : Windows.UI.Color.FromArgb(255, 31, 41, 55);
                var inactiveFg = dark
                    ? Windows.UI.Color.FromArgb(150, 236, 240, 246)
                    : Windows.UI.Color.FromArgb(150, 31, 41, 55);
                var hoverBg = dark
                    ? Windows.UI.Color.FromArgb(36, 255, 255, 255)
                    : Windows.UI.Color.FromArgb(24, 0, 0, 0);
                var pressedBg = dark
                    ? Windows.UI.Color.FromArgb(60, 255, 255, 255)
                    : Windows.UI.Color.FromArgb(42, 0, 0, 0);

                tb.ButtonBackgroundColor = clear;
                tb.ButtonInactiveBackgroundColor = clear;
                tb.ButtonHoverBackgroundColor = hoverBg;
                tb.ButtonPressedBackgroundColor = pressedBg;
                tb.ButtonForegroundColor = fg;
                tb.ButtonHoverForegroundColor = fg;
                tb.ButtonInactiveForegroundColor = inactiveFg;
            }
            catch
            {
                // Windows 10 可能不支持修改按钮颜色，但扩展标题栏本身仍可工作；
                // 按钮仍会叠在透明玻璃区域上。
            }
        }
        catch
        {
            // 极端旧系统上扩展标题栏不可用：回退到系统标题栏，至少保证窗口可拖动/关闭。
            AppTitleBar.Visibility = Visibility.Collapsed;
            RootGrid.RowDefinitions[0].Height = new GridLength(0);
            Grid.SetRow(Nav, 0);
            Grid.SetRowSpan(Nav, 2);
        }
    }

    private void SetupDynamicHighlight(bool dark)
    {
        try
        {
            var compositor = ElementCompositionPreview.GetElementVisual(GlowHost).Compositor;
            var visual = compositor.CreateSpriteVisual();
            visual.Size = new Vector2(760, 760);
            var brush = compositor.CreateRadialGradientBrush();
            var core = dark
                ? Windows.UI.Color.FromArgb(20, 148, 190, 255)
                : Windows.UI.Color.FromArgb(18, 255, 255, 255);
            var mid = dark
                ? Windows.UI.Color.FromArgb(8, 148, 190, 255)
                : Windows.UI.Color.FromArgb(7, 255, 255, 255);
            brush.ColorStops.Add(compositor.CreateColorGradientStop(0f, core));
            brush.ColorStops.Add(compositor.CreateColorGradientStop(0.42f, mid));
            brush.ColorStops.Add(compositor.CreateColorGradientStop(1f, Windows.UI.Color.FromArgb(0, 255, 255, 255)));
            brush.EllipseCenter = new Vector2(0.5f, 0.5f);
            brush.EllipseRadius = new Vector2(0.5f, 0.5f);
            visual.Brush = brush;
            visual.Opacity = 0.85f;
            ElementCompositionPreview.SetElementChildVisual(GlowHost, visual);
            _glowVisual = visual;
            _glowPos = _glowTarget = new Vector2(380, 300);

            _glowTimer = DispatcherQueue.CreateTimer();
            _glowTimer.Interval = TimeSpan.FromMilliseconds(33);
            _glowTimer.Tick += (_, _) => TickGlow();
            _glowTimer.Start();
        }
        catch
        {
            // 高光只是装饰；合成器不可用时保持纯玻璃。
        }
    }

    private void TickGlow()
    {
        if (_glowVisual is null)
        {
            return;
        }

        var w = GlowHost.ActualWidth;
        var h = GlowHost.ActualHeight;
        if (w <= 1 || h <= 1)
        {
            return;
        }

        if (!_pointerActive)
        {
            // 无鼠标时缓慢漂移，弱高光始终有轻微“呼吸感”。
            _glowPhase += 0.016;
            _glowTarget = new Vector2(
                (float)(w * (0.5 + 0.24 * Math.Sin(_glowPhase * 0.23))),
                (float)(h * (0.48 + 0.18 * Math.Cos(_glowPhase * 0.17))));
        }

        _glowPos += (_glowTarget - _glowPos) * 0.10f;
        _glowVisual.Offset = new Vector3(_glowPos.X - 380f, _glowPos.Y - 380f, 0f);
    }

    private void RootGrid_PointerMoved(object sender, PointerRoutedEventArgs e)
    {
        var p = e.GetCurrentPoint(RootGrid).Position;
        _glowTarget = new Vector2((float)p.X, (float)p.Y);
        _pointerActive = true;
    }

    private void RootGrid_PointerExited(object sender, PointerRoutedEventArgs e) => _pointerActive = false;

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
        // 右键菜单 / 下载预检 / 命令行带路径启动时直接落到对应页面；默认首页是概览。
        Nav.SelectedItem = App.PendingScanPath is { Length: > 0 }
            ? ScanItem
            : App.PendingSandboxPath is { Length: > 0 } ? SandboxItem : OverviewItem;

        // 从资源管理器右键 / 命令行带进来的路径：等这一帧布局落定再交给页面，
        // 免得页面实例还没建出来就调用（会静默什么都不做）。
        if (App.PendingScanPath is { Length: > 0 } pendingScan)
        {
            App.PendingScanPath = null;
            DispatcherQueue.TryEnqueue(async () =>
            {
                try
                {
                    await NavigateToScanAsync(pendingScan);
                }
                catch (Exception ex)
                {
                    AuditLog.Write("scan", "startup-arg-failed", false, ex.Message);
                }
            });
        }
        else if (App.PendingSandboxPath is { Length: > 0 } pendingSandbox)
        {
            App.PendingSandboxPath = null;
            DispatcherQueue.TryEnqueue(async () =>
            {
                try
                {
                    await NavigateToSandboxAsync(pendingSandbox);
                }
                catch (Exception ex)
                {
                    AuditLog.Write("sandbox", "startup-arg-failed", false, ex.Message);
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
            "sandbox" => typeof(Views.SandboxPage),
            "quarantine" => typeof(QuarantinePage),
            "trust" => typeof(TrustPage),
            "history" => typeof(HistoryPage),
            "settings" => typeof(SettingsPage),
            _ => null
        };

        if (page is not null && ContentFrame.CurrentSourcePageType != page)
        {
            var fromIndex = PageOrder(ContentFrame.CurrentSourcePageType);
            var toIndex = PageOrder(page);
            var direction = toIndex >= fromIndex
                ? SlideNavigationTransitionEffect.FromRight
                : SlideNavigationTransitionEffect.FromLeft;
            ContentFrame.Navigate(page, null, new SlideNavigationTransitionInfo { Effect = direction });
        }
    }

    private static int PageOrder(Type? page)
    {
        if (page == typeof(OverviewPage)) return 0;
        if (page == typeof(ScanPage)) return 1;
        if (page == typeof(Views.SandboxPage)) return 2;
        if (page == typeof(QuarantinePage)) return 3;
        if (page == typeof(TrustPage)) return 4;
        if (page == typeof(HistoryPage)) return 5;
        if (page == typeof(SettingsPage)) return 6;
        return 0;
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

    /// <summary>切到 OneSync 沙箱页并直接载入样本（右键菜单 / 下载预检 / 托盘入口共用）。</summary>
    public async Task NavigateToSandboxAsync(string path)
    {
        Nav.SelectedItem = SandboxItem;
        for (var i = 0; i < 60; i++)
        {
            if (ContentFrame.Content is SandboxPage page)
            {
                page.PrepareSample(path);
                return;
            }
            await Task.Delay(25);
        }
        AuditLog.Write("sandbox", "navigate-timeout", false, path);
    }

    /// <summary>非 UI 线程（下载守护）也能调用：把窗口叫出来并送进沙箱。</summary>
    public void OpenInSandbox(string path)
    {
        DispatcherQueue.TryEnqueue(async () =>
        {
            try
            {
                RestoreFromTray();
                await NavigateToSandboxAsync(path);
            }
            catch (Exception ex)
            {
                AuditLog.Write("sandbox", "open-failed", false, ex.Message);
            }
        });
    }

    /// <summary>托盘菜单：选一个文件直接送进沙箱。</summary>
    public async Task OpenSandboxPickerAsync()
    {
        try
        {
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
            var path = NativeFileDialog.PickFile(
                hwnd,
                "选择要送进 OneSync 沙箱的样本",
                "可执行文件与样本 (*.exe;*.dll;*.scr;*.com;*.bat;*.cmd;*.msi;*.sys;*.bin)",
                "*.exe;*.dll;*.scr;*.com;*.bat;*.cmd;*.msi;*.sys;*.bin;*.*");
            if (string.IsNullOrWhiteSpace(path)) return;
            RestoreFromTray();
            await NavigateToSandboxAsync(path);
        }
        catch (Exception ex)
        {
            AuditLog.Write("sandbox", "picker-failed", false, ex.Message);
        }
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

