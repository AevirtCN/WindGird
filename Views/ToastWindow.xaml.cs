using System.Numerics;
using System.Runtime.InteropServices;
using Microsoft.UI.Composition;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Graphics;
using WinRT.Interop;
using WindGird.UI.Services;

namespace WindGird.UI.Views;

/// <summary>
/// V1.3.1 右下角液态玻璃弹窗（WinUI 3 合成器版本）：
/// 80% 桌面虚化底 + 1% 磨砂控件 + 跟随鼠标的极弱高光，12px 圆角。
/// </summary>
public sealed partial class ToastWindow : Window
{
    private const int WidthDip = 404;
    private const int NormalHeightDip = 132;
    private const int PromptHeightDip = 168;
    private const int RadiusDip = 12;
    private const int EdgeMarginDip = 12;
    private const int GwlStyle = -16;
    private const int GwlExStyle = -20;
    private const long WsBorder = 0x00800000L;
    private const long WsDlgFrame = 0x00400000L;
    private const long WsCaption = 0x00C00000L;
    private const long WsThickFrame = 0x00040000L;
    private const long WsSysMenu = 0x00080000L;
    private const long WsExDlgModalFrame = 0x00000001L;
    private const long WsExWindowEdge = 0x00000100L;
    private const long WsExClientEdge = 0x00000200L;
    private const long WsExStaticEdge = 0x00020000L;
    private const long WsExToolWindow = 0x00000080L;
    private const long WsExNoActivate = 0x08000000L;
    private const int SwShowNoActivate = 4;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpFrameChanged = 0x0020;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;

    private readonly int _slot;
    private readonly Action? _action;
    private readonly Action? _secondaryAction;
    private readonly Action? _closedWithoutChoice;
    private readonly Action<ToastWindow>? _closedCallback;
    private readonly double _autoDismissSeconds;
    private readonly int _heightDip;
    private bool _choiceMade;
    private readonly DispatcherQueueTimer _dismissTimer;
    private readonly DispatcherQueueTimer _glowTimer;
    private GlassBackdrop? _glass;
    private SpriteVisual? _glowVisual;
    private Vector2 _glowPos = new(190, 150);
    private Vector2 _glowTarget = new(190, 150);
    private bool _pointerActive;
    private double _glowPhase;
    private bool _dismissed;
    private double _scale = 1.0;
    private int _widthPx = WidthDip;
    private int _heightPx = NormalHeightDip;
    private int _radiusPx = RadiusDip;
    private int _edgeMarginPx = EdgeMarginDip;

    public ToastWindow(string title, string body, string kind, string? actionText, Action? action,
        int slot, Action<ToastWindow>? closed = null, string? secondaryActionText = null,
        Action? secondaryAction = null, double autoDismissSeconds = 6.5,
        Action? closedWithoutChoice = null)
    {
        InitializeComponent();
        _slot = slot;
        _action = action;
        _secondaryAction = secondaryAction;
        _closedWithoutChoice = closedWithoutChoice;
        _closedCallback = closed;
        _autoDismissSeconds = autoDismissSeconds > 0 ? autoDismissSeconds : 6.5;
        _heightDip = secondaryActionText is not null || secondaryAction is not null ? PromptHeightDip : NormalHeightDip;
        Root.Height = _heightDip;
        if (_heightDip > NormalHeightDip)
        {
            BodyText.MaxHeight = 78;
        }

        Title = "WindGird";
        ConfigureWindow();

        try { _glass = GlassBackdrop.Apply(this, false); } catch { }
        SetupGlow();

        TitleText.Text = title;
        BodyText.Text = body;
        if (!string.IsNullOrWhiteSpace(actionText) && action is not null)
        {
            ActionButton.Content = actionText;
            ActionButton.Visibility = Visibility.Visible;
        }
        if (!string.IsNullOrWhiteSpace(secondaryActionText) && secondaryAction is not null)
        {
            SecondaryButton.Content = secondaryActionText;
            SecondaryButton.Visibility = Visibility.Visible;
        }

        ApplyKind(kind);

        Root.Opacity = 1;
        Root.Loaded += (_, _) =>
        {
            AnimateIn();
            RefreshMetrics();
            MakeBorderless();
            ApplyRoundedRegion();
        };

        _dismissTimer = DispatcherQueue.CreateTimer();
        _dismissTimer.Interval = TimeSpan.FromSeconds(_autoDismissSeconds);
        _dismissTimer.Tick += (_, _) => Dismiss();

        _glowTimer = DispatcherQueue.CreateTimer();
        _glowTimer.Interval = TimeSpan.FromMilliseconds(33);
        _glowTimer.Tick += (_, _) => TickGlow();

        Closed += (_, _) =>
        {
            try { _dismissTimer.Stop(); } catch { }
            try { _glowTimer.Stop(); } catch { }
            _glass?.Dispose();
            _glass = null;
            if (!_choiceMade)
            {
                try { _closedWithoutChoice?.Invoke(); } catch { }
            }
            _closedCallback?.Invoke(this);
        };
    }

    private void RefreshMetrics()
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            if (hwnd != IntPtr.Zero)
            {
                var dpi = GetDpiForWindow(hwnd);
                if (dpi >= 48)
                {
                    _scale = dpi / 96.0;
                }
            }
        }
        catch
        {
            _scale = 1.0;
        }

        _widthPx = Math.Max(1, (int)Math.Round(WidthDip * _scale));
        _heightPx = Math.Max(1, (int)Math.Round(_heightDip * _scale));
        _radiusPx = Math.Max(1, (int)Math.Round(RadiusDip * _scale));
        _edgeMarginPx = Math.Max(0, (int)Math.Round(EdgeMarginDip * _scale));
    }

    private void ConfigureWindow()
    {
        RefreshMetrics();
        try
        {
            if (AppWindow.Presenter is OverlappedPresenter presenter)
            {
                presenter.SetBorderAndTitleBar(false, false);
                presenter.IsResizable = false;
                presenter.IsMaximizable = false;
                presenter.IsMinimizable = false;
                presenter.IsAlwaysOnTop = true;
            }
        }
        catch
        {
            // 某些旧系统 Presenter 能力有限，不影响弹窗内容
        }

        MakeBorderless();
        PositionWindow();
        ApplyRoundedRegion();
    }

    /// <summary>
    /// 真正去掉 Win32 边框：OverlappedPresenter.SetBorderAndTitleBar(false, false) 在 Win10 上
    /// 仍会保留 WS_BORDER / WS_SYSMENU（画出一圈 1px 白框），并可能保留 WS_EX_WINDOWEDGE。
    /// 这里直接清掉这些样式并刷新边框缓存；Win11 上同时关闭 DWM 自带描边/圆角，圆角完全交给
    /// SetWindowRgn，避免系统圆角与 XAML 12px 圆角错位露白。
    /// </summary>
    private void MakeBorderless()
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            if (hwnd == IntPtr.Zero)
            {
                return;
            }

            var style = GetWindowLongPtr(hwnd, GwlStyle).ToInt64();
            style &= ~(WsBorder | WsDlgFrame | WsCaption | WsThickFrame | WsSysMenu);
            SetWindowLongPtr(hwnd, GwlStyle, new IntPtr(style));

            var ex = GetWindowLongPtr(hwnd, GwlExStyle).ToInt64();
            ex = (ex | WsExToolWindow | WsExNoActivate)
                 & ~(WsExDlgModalFrame | WsExWindowEdge | WsExClientEdge | WsExStaticEdge);
            SetWindowLongPtr(hwnd, GwlExStyle, new IntPtr(ex));

            SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0,
                SwpNoMove | SwpNoSize | SwpNoZOrder | SwpNoActivate | SwpFrameChanged);
            try
            {
                var noRound = 1; // DWMWCP_DONOTROUND
                DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref noRound, sizeof(int));
                var none = unchecked((int)0xFFFFFFFE); // DWMWA_COLOR_NONE
                DwmSetWindowAttribute(hwnd, DwmwaBorderColor, ref none, sizeof(int));
            }
            catch
            {
                // Windows 10 没有这些 DWM 属性；清掉 Win32 样式后已无系统边框。
            }
        }
        catch
        {
            // 样式清理失败时仍保留圆角区域裁剪
        }
    }

    /// <summary>
    /// 按当前 DPI 用圆角窗口区域裁出 12px 圆角（物理像素 = DIP × 缩放），
    /// 避免高 DPI 下固定 404×132 区域与 XAML 尺寸不一致露出白边。
    /// AppWindow.Show/MoveAndResize 可能重置 HWND 区域，所以显示后再补一次。
    /// </summary>
    private void ApplyRoundedRegion()
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            if (hwnd == IntPtr.Zero)
            {
                return;
            }

            var region = CreateRoundRectRgn(0, 0, _widthPx + 1, _heightPx + 1, _radiusPx * 2, _radiusPx * 2);
            if (region != IntPtr.Zero)
            {
                SetWindowRgn(hwnd, region, true);
            }
        }
        catch
        {
            // 裁剪失败时仍保留圆角 XAML 玻璃层
        }
    }

    private void PositionWindow()
    {
        try
        {
            var area = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary).WorkArea;
            var gap = Math.Max(0, (int)Math.Round(4 * _scale));
            var x = area.X + area.Width - _widthPx - _edgeMarginPx;
            var y = area.Y + area.Height - _heightPx - _edgeMarginPx - Math.Max(0, _slot) * (_heightPx - gap);
            AppWindow.MoveAndResize(new RectInt32(x, y, _widthPx, _heightPx));
        }
        catch
        {
            // 位置计算失败时使用系统默认位置
        }
    }

    public void ShowToast()
    {
        try
        {
            AppWindow.Show();
            var hwnd = WindowNative.GetWindowHandle(this);
            ShowWindow(hwnd, SwShowNoActivate);
            RefreshMetrics();
            MakeBorderless();
            PositionWindow();
            MakeBorderless();
            ApplyRoundedRegion();
            DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () =>
            {
                MakeBorderless();
                ApplyRoundedRegion();
            });
        }
        catch
        {
            try { Activate(); } catch { }
        }
        _glowTimer.Start();
        _dismissTimer.Start();
    }

    private void SetupGlow()
    {
        try
        {
            var compositor = ElementCompositionPreview.GetElementVisual(GlowHost).Compositor;
            var visual = compositor.CreateSpriteVisual();
            visual.Size = new Vector2(360, 360);
            var brush = compositor.CreateRadialGradientBrush();
            brush.ColorStops.Add(compositor.CreateColorGradientStop(0f, Windows.UI.Color.FromArgb(18, 255, 255, 255)));
            brush.ColorStops.Add(compositor.CreateColorGradientStop(0.42f, Windows.UI.Color.FromArgb(7, 255, 255, 255)));
            brush.ColorStops.Add(compositor.CreateColorGradientStop(1f, Windows.UI.Color.FromArgb(0, 255, 255, 255)));
            brush.EllipseCenter = new Vector2(0.5f, 0.5f);
            brush.EllipseRadius = new Vector2(0.5f, 0.5f);
            visual.Brush = brush;
            visual.Opacity = 0.85f;
            visual.Offset = new Vector3(_glowPos.X - 180, _glowPos.Y - 180, 0);
            ElementCompositionPreview.SetElementChildVisual(GlowHost, visual);
            _glowVisual = visual;
        }
        catch
        {
            // 高光可选
        }
    }

    private void TickGlow()
    {
        if (_glowVisual is null)
        {
            return;
        }

        if (!_pointerActive)
        {
            _glowPhase += 0.016;
            _glowTarget = new Vector2(
                (float)(190 + 120 * Math.Sin(_glowPhase * 0.45)),
                (float)(150 + 55 * Math.Cos(_glowPhase * 0.31)));
        }

        _glowPos += (_glowTarget - _glowPos) * 0.12f;
        _glowVisual.Offset = new Vector3(_glowPos.X - 180f, _glowPos.Y - 180f, 0f);
    }

    private void Root_PointerMoved(object sender, PointerRoutedEventArgs e)
    {
        var p = e.GetCurrentPoint(Root).Position;
        _glowTarget = new Vector2((float)p.X, (float)p.Y);
        _pointerActive = true;
    }

    private void Root_PointerExited(object sender, PointerRoutedEventArgs e) => _pointerActive = false;

    private void ApplyKind(string kind)
    {
        switch (kind)
        {
            case "danger":
            case "malicious":
                AccentBar.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 220, 38, 38));
                IconText.Text = "!";
                IconText.Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 220, 38, 38));
                IconBadge.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(24, 253, 236, 236));
                break;
            case "warning":
                AccentBar.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 229, 154, 47));
                IconText.Text = "!";
                IconText.Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 194, 116, 12));
                IconBadge.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(24, 254, 243, 226));
                break;
            case "clean":
                AccentBar.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 34, 160, 107));
                IconText.Text = "✓";
                IconText.Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 22, 163, 74));
                IconBadge.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(24, 232, 247, 239));
                break;
            default:
                AccentBar.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 37, 99, 235));
                IconText.Text = "i";
                IconText.Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 37, 99, 235));
                IconBadge.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(24, 234, 242, 255));
                break;
        }
    }

    private void AnimateIn()
    {
        // 不使用 Storyboard 修改 Root.Opacity：WinUI 二级窗口里动画停止时可能停在中间帧，
        // 导致整张玻璃弹窗看起来发灰。直接以完全不透明显示，移动手感交给高光。
        Root.Opacity = 1;
    }

    public void Dismiss()
    {
        if (_dismissed)
        {
            return;
        }

        _dismissed = true;
        try { _dismissTimer.Stop(); } catch { }
        Close();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Dismiss();

    private void Action_Click(object sender, RoutedEventArgs e)
    {
        if (_choiceMade) return;
        _choiceMade = true;
        var action = _action;
        Dismiss();
        try { action?.Invoke(); } catch { }
    }

    private void Secondary_Click(object sender, RoutedEventArgs e)
    {
        if (_choiceMade) return;
        _choiceMade = true;
        var action = _secondaryAction;
        Dismiss();
        try { action?.Invoke(); } catch { }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateRoundRectRgn(int left, int top, int right, int bottom, int widthEllipse, int heightEllipse);

    [DllImport("user32.dll")]
    private static extern int SetWindowRgn(IntPtr hwnd, IntPtr hRgn, bool redraw);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtr")]
    private static extern IntPtr GetWindowLongPtr(IntPtr hwnd, int index);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtr")]
    private static extern IntPtr SetWindowLongPtr(IntPtr hwnd, int index, IntPtr value);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hwnd, int command);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hwnd, IntPtr insertAfter,
        int x, int y, int cx, int cy, uint flags);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
}
