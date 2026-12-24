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
/// V1.2.2 右下角液态玻璃弹窗（WinUI 3 合成器版本）：
/// 透明根容器 + 5% 磨砂系统 Acrylic + 跟随鼠标的极弱高光。
/// </summary>
public sealed partial class ToastWindow : Window
{
    private const int WidthPx = 404;
    private const int HeightPx = 132;
    private const int GwlExStyle = -20;
    private const long WsExToolWindow = 0x00000080L;
    private const long WsExNoActivate = 0x08000000L;
    private const int SwShowNoActivate = 4;

    private readonly int _slot;
    private readonly Action? _action;
    private readonly Action<ToastWindow>? _closedCallback;
    private readonly DispatcherQueueTimer _dismissTimer;
    private readonly DispatcherQueueTimer _glowTimer;
    private GlassBackdrop? _glass;
    private SpriteVisual? _glowVisual;
    private Vector2 _glowPos = new(190, 150);
    private Vector2 _glowTarget = new(190, 150);
    private bool _pointerActive;
    private double _glowPhase;
    private bool _dismissed;

    public ToastWindow(string title, string body, string kind, string? actionText, Action? action,
        int slot, Action<ToastWindow>? closed = null)
    {
        InitializeComponent();
        _slot = slot;
        _action = action;
        _closedCallback = closed;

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

        ApplyKind(kind);

        Root.Opacity = 1;
        Root.Loaded += (_, _) =>
        {
            AnimateIn();
            ApplyRoundedRegion();
        };

        _dismissTimer = DispatcherQueue.CreateTimer();
        _dismissTimer.Interval = TimeSpan.FromSeconds(6.5);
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
            _closedCallback?.Invoke(this);
        };
    }

    private void ConfigureWindow()
    {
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

        PositionWindow();

        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            var ex = GetWindowLongPtr(hwnd, GwlExStyle).ToInt64();
            SetWindowLongPtr(hwnd, GwlExStyle, new IntPtr(ex | WsExToolWindow | WsExNoActivate));
        }
        catch
        {
            // 防抢焦点/圆角裁剪失败时退化为普通置顶窗口
        }

        ApplyRoundedRegion();
    }

    /// <summary>
    /// 用圆角窗口区域裁掉 Win10 无边框窗口的四角与系统方框。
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

            var region = CreateRoundRectRgn(0, 0, WidthPx + 1, HeightPx + 1, 24, 24);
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
            var x = area.X + area.Width - WidthPx - 12;
            var y = area.Y + area.Height - HeightPx - 12 - Math.Max(0, _slot) * (HeightPx - 4);
            AppWindow.MoveAndResize(new RectInt32(x, y, WidthPx, HeightPx));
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
            PositionWindow();
            ApplyRoundedRegion();
            DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, ApplyRoundedRegion);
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
                IconBadge.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(56, 253, 236, 236));
                break;
            case "warning":
                AccentBar.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 229, 154, 47));
                IconText.Text = "!";
                IconText.Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 194, 116, 12));
                IconBadge.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(56, 254, 243, 226));
                break;
            case "clean":
                AccentBar.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 34, 160, 107));
                IconText.Text = "✓";
                IconText.Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 22, 163, 74));
                IconBadge.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(56, 232, 247, 239));
                break;
            default:
                AccentBar.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 37, 99, 235));
                IconText.Text = "i";
                IconText.Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 37, 99, 235));
                IconBadge.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(56, 234, 242, 255));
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
        var action = _action;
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
}
