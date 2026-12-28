using System.Numerics;
using Microsoft.UI.Composition;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.UI;
using WindGird.UI.Services;
using WindGird.UI.Services.Wpf;

namespace WindGird.UI.Views;

/// <summary>
/// 屏幕顶部中央的“流体云”实时动态条：
/// 先以 44×44 圆形图标出现，500ms 后向两侧展开为“事件名称 | 内容”，
/// 收起时整体上移出屏幕。玻璃底由真实系统 Acrylic 提供。
/// </summary>
public sealed partial class FluidCloudWindow : Window
{
    private const double CollapsedWidthDip = 44;
    private const double HeightDip = 44;
    private const double TopMarginDip = 10;
    private const int RadiusDip = 22;

    private static readonly Dictionary<string, SvgImageSource> IconCache = new();

    private DispatcherQueueTimer? _expandTimer;
    private DispatcherQueueTimer? _collapseTimer;
    private DispatcherQueueTimer? _widthTimer;
    private DispatcherQueueTimer? _hideTimer;

    private bool _shown;
    private bool _shellApplied;
    private bool _expanded;
    private bool _expanding;
    private bool _collapsing;
    private bool _sticky;
    private double _currentWidth = CollapsedWidthDip;
    private double _animFrom;
    private double _animTo;
    private long _animStartMs;
    private int _animDurationMs;
    private Action? _animDone;
    private string _eventName = "";
    private string _content = "";
    private NotificationKind _kind = NotificationKind.Info;

    public FluidCloudWindow()
    {
        InitializeComponent();
        ContentText.MaxWidth = 420;
    }

    private static DispatcherQueue Queue => Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread()!;

    public void Update(string eventName, string content, NotificationKind kind, bool sticky, double holdSeconds = 4.2)
    {
        _eventName = eventName ?? "";
        _content = content ?? "";
        _kind = kind;
        _sticky = sticky;

        EventText.Text = _eventName;
        ContentText.Text = _content;
        UpdateIcon();

        if (!_shown)
        {
            BeginShow(sticky, holdSeconds);
            return;
        }

        if (_collapsing)
        {
            CancelCollapse();
            ResetRootVisual();
            _collapsing = false;
            _expanding = false;
            _expanded = true;
            TextHost.Visibility = Visibility.Visible;
        }

        if (_expanding || _expanded)
        {
            var target = MeasureTargetWidth();
            if (_expanded && Math.Abs(target - _currentWidth) > 2.0)
            {
                StartWidthAnimation(_currentWidth, target, 260);
            }
            else if (_expanding)
            {
                _animTo = target;
            }
        }

        if (_sticky) CancelCollapse();
        else if (_expanded) ScheduleCollapse(holdSeconds);
        // 还在 500ms 收起态等待展开时只更新文字，不重置展开计时器，避免扫描进度频繁刷新导致一直不展开。
    }

    private void BeginShow(bool sticky, double holdSeconds)
    {
        _shown = true;
        _expanded = false;
        _expanding = false;
        _collapsing = false;
        _currentWidth = CollapsedWidthDip;

        try
        {
            ResetRootVisual();
            TextHost.Visibility = Visibility.Collapsed;
            TextHost.Opacity = 0;
            _currentWidth = CollapsedWidthDip;
            ApplyBounds(CollapsedWidthDip);
            WindowChrome.ShowNoActivate(this, alreadyShown: false);
            ApplyShell();
            ApplyBounds(CollapsedWidthDip);
        }
        catch
        {
            // 忽略，仍继续展开逻辑
        }

        AnimateIconIn();
        ScheduleExpand(500, sticky, holdSeconds);
    }

    private void ApplyShell()
    {
        if (_shellApplied) return;
        _shellApplied = true;
        try
        {
            WindowChrome.MakeBorderless(this, noActivate: true);
            GlassBackdrop.Apply(this, false);
        }
        catch
        {
            // 忽略
        }
    }

    private void ResetRootVisual()
    {
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(Root);
            visual.Offset = Vector3.Zero;
            visual.Opacity = 1f;
        }
        catch
        {
            // 忽略
        }
    }

    private void UpdateIcon()
    {
        var accent = _kind switch
        {
            NotificationKind.Danger => Color.FromArgb(255, 220, 38, 38),
            NotificationKind.Warning => Color.FromArgb(255, 217, 119, 6),
            NotificationKind.Clean => Color.FromArgb(255, 22, 163, 74),
            _ => Color.FromArgb(255, 37, 99, 235),
        };
        IconBadge.Background = new SolidColorBrush(accent);

        var file = _eventName.Contains("扫描") ? "notify-scan.svg"
            : _eventName.Contains("拦截") || _eventName.Contains("阻止") ? "notify-block.svg"
            : _eventName.Contains("隔离") ? "notify-quarantine.svg"
            : _kind switch
            {
                NotificationKind.Danger or NotificationKind.Warning => "notify-warning.svg",
                NotificationKind.Clean => "notify-clean.svg",
                _ => "notify-info.svg",
            };

        if (!IconCache.TryGetValue(file, out var source))
        {
            source = new SvgImageSource(new Uri($"ms-appx:///Assets/Icons/{file}"));
            IconCache[file] = source;
        }
        IconImage.Source = source;
    }

    private void AnimateIconIn()
    {
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(IconBadge);
            visual.CenterPoint = new Vector3(14f, 14f, 0);
            var compositor = visual.Compositor;
            var ease = compositor.CreateCubicBezierEasingFunction(new Vector2(0.16f, 1f), new Vector2(0.3f, 1f));
            var scale = compositor.CreateVector3KeyFrameAnimation();
            scale.InsertKeyFrame(0f, new Vector3(0.35f, 0.35f, 1f));
            scale.InsertKeyFrame(0.72f, new Vector3(1.12f, 1.12f, 1f), ease);
            scale.InsertKeyFrame(1f, Vector3.One, ease);
            scale.Duration = TimeSpan.FromMilliseconds(430);
            visual.StartAnimation("Scale", scale);
            var opacity = compositor.CreateScalarKeyFrameAnimation();
            opacity.InsertKeyFrame(0f, 0f);
            opacity.InsertKeyFrame(1f, 1f, ease);
            opacity.Duration = TimeSpan.FromMilliseconds(260);
            visual.StartAnimation("Opacity", opacity);
        }
        catch
        {
            // 忽略
        }
    }

    private void ScheduleExpand(double delayMs, bool sticky, double holdSeconds)
    {
        _expandTimer?.Stop();
        _expandTimer ??= Queue.CreateTimer();
        _expandTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
        _expandTimer.IsRepeating = false;
        _expandTimer.Tick -= OnExpandTimerTick;
        _expandTimer.Tick += OnExpandTimerTick;
        _expandTimer.Start();
    }

    private void OnExpandTimerTick(DispatcherQueueTimer sender, object args)
    {
        sender.Stop();
        if (!_shown || _collapsing) return;
        BeginExpand();
    }

    private void BeginExpand()
    {
        if (!_shown) return;
        _expanding = true;
        _expanded = false;
        TextHost.Visibility = Visibility.Visible;
        var target = MeasureTargetWidth();
        TextHost.Opacity = 0;
        AnimateTextIn();

        _animDone = () =>
        {
            if (!_shown) return;
            _expanding = false;
            _expanded = true;
            if (_sticky)
            {
                CancelCollapse();
            }
            else
            {
                ScheduleCollapse(4.2);
            }
        };
        StartWidthAnimation(CollapsedWidthDip, target, 430);
    }

    private void AnimateTextIn()
    {
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(TextHost);
            var compositor = visual.Compositor;
            var ease = compositor.CreateCubicBezierEasingFunction(new Vector2(0.16f, 1f), new Vector2(0.3f, 1f));
            var opacity = compositor.CreateScalarKeyFrameAnimation();
            opacity.DelayTime = TimeSpan.FromMilliseconds(150);
            opacity.InsertKeyFrame(0f, 0f);
            opacity.InsertKeyFrame(1f, 1f, ease);
            opacity.Duration = TimeSpan.FromMilliseconds(260);
            visual.StartAnimation("Opacity", opacity);

            visual.Offset = new Vector3(-8, 0, 0);
            var offset = compositor.CreateVector3KeyFrameAnimation();
            offset.DelayTime = TimeSpan.FromMilliseconds(100);
            offset.InsertKeyFrame(0f, new Vector3(-8, 0, 0));
            offset.InsertKeyFrame(1f, Vector3.Zero, ease);
            offset.Duration = TimeSpan.FromMilliseconds(300);
            visual.StartAnimation("Offset", offset);
        }
        catch
        {
            // 忽略
        }
    }

    private double MeasureTargetWidth()
    {
        try
        {
            TextHost.Visibility = Visibility.Visible;
            var previousOpacity = TextHost.Opacity;
            TextHost.Measure(new Windows.Foundation.Size(double.PositiveInfinity, HeightDip));
            var textWidth = TextHost.DesiredSize.Width;
            var target = 44 + 2 + textWidth + 14;
            return Math.Clamp(target, 128, 560);
        }
        catch
        {
            var estimate = 44 + _eventName.Length * 13.5 + _content.Length * 12.5 + 42;
            return Math.Clamp(estimate, 128, 560);
        }
    }

    private void StartWidthAnimation(double from, double to, int durationMs)
    {
        _widthTimer?.Stop();
        _widthTimer ??= Queue.CreateTimer();
        _widthTimer.Interval = TimeSpan.FromMilliseconds(15);
        _widthTimer.IsRepeating = true;
        _widthTimer.Tick -= OnWidthTick;
        _widthTimer.Tick += OnWidthTick;
        _animFrom = from;
        _animTo = to;
        _animStartMs = Environment.TickCount64;
        _animDurationMs = Math.Max(60, durationMs);
        _widthTimer.Start();
    }

    private void OnWidthTick(DispatcherQueueTimer sender, object args)
    {
        if (!_shown)
        {
            sender.Stop();
            return;
        }

        var raw = Math.Clamp((Environment.TickCount64 - _animStartMs) / (double)_animDurationMs, 0.0, 1.0);
        // easeOutBack：末端轻微回弹，展开更有弹性
        const double c1 = 1.22;
        const double c3 = c1 + 1.0;
        var t = raw - 1.0;
        var eased = 1.0 + c3 * t * t * t + c1 * t * t;
        var width = _animFrom + (_animTo - _animFrom) * eased;
        _currentWidth = width;
        ApplyBounds(width);

        if (raw >= 1.0)
        {
            sender.Stop();
            _currentWidth = _animTo;
            ApplyBounds(_animTo);
            var done = _animDone;
            _animDone = null;
            done?.Invoke();
        }
    }

    private void ApplyBounds(double widthDip)
    {
        try
        {
            var scale = WindowChrome.GetScale(this);
            var widthPx = Math.Max(1, (int)Math.Round(widthDip * scale));
            var heightPx = Math.Max(1, (int)Math.Round(HeightDip * scale));
            var work = WindowChrome.WorkArea(this);
            var x = work.X + (work.Width - widthPx) / 2;
            var y = work.Y + (int)Math.Round(TopMarginDip * scale);
            var rect = new Windows.Graphics.RectInt32(x, y, widthPx, heightPx);
            var radiusPx = (int)Math.Round(RadiusDip * scale);
            WindowChrome.SetBounds(this, rect, radiusPx);
        }
        catch
        {
            // 忽略
        }
    }

    private void ScheduleCollapse(double delaySeconds)
    {
        if (_sticky) return;
        _collapseTimer?.Stop();
        _collapseTimer ??= Queue.CreateTimer();
        _collapseTimer.Interval = TimeSpan.FromSeconds(Math.Max(0.6, delaySeconds));
        _collapseTimer.IsRepeating = false;
        _collapseTimer.Tick -= OnCollapseTimerTick;
        _collapseTimer.Tick += OnCollapseTimerTick;
        _collapseTimer.Start();
    }

    private void CancelCollapse()
    {
        try { _collapseTimer?.Stop(); } catch { }
    }

    private void OnCollapseTimerTick(DispatcherQueueTimer sender, object args)
    {
        sender.Stop();
        if (!_shown || _sticky) return;
        BeginCollapse();
    }

    private void BeginCollapse()
    {
        if (!_shown || _collapsing) return;
        _collapsing = true;
        _expanding = false;
        _expanded = false;
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(Root);
            var compositor = visual.Compositor;
            var ease = compositor.CreateCubicBezierEasingFunction(new Vector2(0.4f, 0f), new Vector2(0.7f, 0.2f));

            var offset = compositor.CreateVector3KeyFrameAnimation();
            offset.InsertKeyFrame(0f, Vector3.Zero);
            offset.InsertKeyFrame(1f, new Vector3(0, -66, 0), ease);
            offset.Duration = TimeSpan.FromMilliseconds(240);
            visual.StartAnimation("Offset", offset);

            var opacity = compositor.CreateScalarKeyFrameAnimation();
            opacity.InsertKeyFrame(0f, 1f);
            opacity.InsertKeyFrame(0.65f, 0.85f, ease);
            opacity.InsertKeyFrame(1f, 0f, ease);
            opacity.Duration = TimeSpan.FromMilliseconds(240);
            visual.StartAnimation("Opacity", opacity);
        }
        catch
        {
            // 忽略
        }

        _hideTimer?.Stop();
        _hideTimer ??= Queue.CreateTimer();
        _hideTimer.Interval = TimeSpan.FromMilliseconds(250);
        _hideTimer.IsRepeating = false;
        _hideTimer.Tick -= OnHideTimerTick;
        _hideTimer.Tick += OnHideTimerTick;
        _hideTimer.Start();
    }

    private void OnHideTimerTick(DispatcherQueueTimer sender, object args)
    {
        sender.Stop();
        if (!_collapsing) return;
        _collapsing = false;
        _shown = false;
        _expanded = false;
        _expanding = false;
        _expandTimer?.Stop();
        _widthTimer?.Stop();
        _collapseTimer?.Stop();
        try { AppWindow.Hide(); } catch { }
        ResetRootVisual();
        TextHost.Visibility = Visibility.Collapsed;
        _currentWidth = CollapsedWidthDip;
    }
}