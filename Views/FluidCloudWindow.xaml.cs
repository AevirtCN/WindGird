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
/// 先以 44×44 圆形图标出现，约 0.5 秒后向两侧展开为“事件名称 | 内容”，
/// 收起时整体向上移出屏幕；展开、保持与收起都由同一个 UI 计时器状态机驱动，避免卡片卡住不消失。
/// </summary>
public sealed partial class FluidCloudWindow : Window
{
    private const double CollapsedWidthDip = 44;
    private const double HeightDip = 44;
    private const double TopMarginDip = 10;
    private const int ExpandDelayMs = 500;
    private const int ExpandDurationMs = 430;
    private const int CollapseDurationMs = 250;

    private static readonly Dictionary<string, SvgImageSource> IconCache = new();

    private readonly DispatcherQueueTimer _tick;
    private GlassBackdrop? _glass;
    private double _radiusDip = 12;
    private bool _tickRunning;
    private bool _shown;
    private bool _shellApplied;
    private bool _expanded;
    private bool _expanding;
    private bool _collapsing;
    private bool _widthAnimating;
    private bool _sticky;
    private double _currentWidth = CollapsedWidthDip;
    private double _holdSeconds = 4.2;
    private long _expandAtMs;
    private long _collapseAtMs = long.MaxValue;
    private long _widthAnimStartMs;
    private double _widthFrom;
    private double _widthTo;
    private int _widthAnimMs;
    private long _collapseAnimStartMs;
    private string _eventName = "";
    private string _content = "";
    private NotificationKind _kind = NotificationKind.Info;
    private double _ciOffsetDip;
    private long _lastOverlapCheckMs;

    public FluidCloudWindow()
    {
        InitializeComponent();
        ContentText.MaxWidth = 420;
        _tick = DispatcherQueue.GetForCurrentThread()!.CreateTimer();
        _tick.Interval = TimeSpan.FromMilliseconds(16);
        _tick.IsRepeating = true;
        _tick.Tick += OnTick;
        ApplyAppearance();
        GlassTheme.Changed += OnGlassThemeChanged;
        GlassTheme.FrostChanged += OnGlassFrostChanged;
    }

    private void OnGlassThemeChanged()
    {
        ApplyAppearance();
        if (_shown)
        {
            ApplyBounds(_currentWidth);
        }
    }

    private void OnGlassFrostChanged()
    {
        try { _glass?.UpdateFrost(); } catch { }
    }

    private void ApplyAppearance()
    {
        _radiusDip = Math.Min(HeightDip / 2, GlassTheme.OtherCornerRadius);
        Pill.CornerRadius = new CornerRadius(_radiusDip);

        // 流体云玻璃透明度随“玻璃透明程度”滑块变化。
        var factor = Math.Clamp(GlassTheme.GlassOpacity / 100.0, 0, 1);
        byte A(byte baseAlpha) => (byte)Math.Round(baseAlpha * factor);
        var brush = new LinearGradientBrush { StartPoint = new Windows.Foundation.Point(0, 0), EndPoint = new Windows.Foundation.Point(1, 1) };
        brush.GradientStops.Add(new GradientStop { Color = Color.FromArgb(A(207), 255, 255, 255), Offset = 0 });
        brush.GradientStops.Add(new GradientStop { Color = Color.FromArgb(A(166), 255, 255, 255), Offset = 0.6 });
        brush.GradientStops.Add(new GradientStop { Color = Color.FromArgb(A(140), 255, 255, 255), Offset = 1 });
        Pill.Background = brush;
    }

    public void Update(string eventName, string content, NotificationKind kind, bool sticky, double holdSeconds = 4.2)
    {
        _eventName = eventName ?? "";
        _content = content ?? "";
        _kind = kind;
        _sticky = sticky;
        _holdSeconds = Math.Clamp(holdSeconds <= 0 ? 4.2 : holdSeconds, 0.8, 30);

        EventText.Text = _eventName;
        ContentText.Text = _content;
        UpdateIcon();

        var now = Environment.TickCount64;
        if (!_shown)
        {
            BeginShow(now);
            return;
        }

        if (_collapsing)
        {
            // 收起动画中途又来了新动态：恢复显示并继续更新。
            _collapsing = false;
            _expanding = false;
            _expanded = true;
            ResetRootVisual();
            TextHost.Visibility = Visibility.Visible;
            TextHost.Opacity = 1;
            ApplyBounds(_currentWidth);
        }

        if (_expanding || _expanded)
        {
            var target = MeasureTargetWidth();
            if (_expanded)
            {
                if (Math.Abs(target - _currentWidth) > 2.0)
                {
                    StartWidthAnimation(_currentWidth, target, 240, now);
                }
            }
            else if (_widthAnimating)
            {
                _widthTo = target;
            }
        }

        if (_sticky)
        {
            _collapseAtMs = long.MaxValue;
        }
        else if (_expanded)
        {
            _collapseAtMs = now + (long)(_holdSeconds * 1000);
        }
        else
        {
            var remaining = _expanding
                ? Math.Max(0, _widthAnimStartMs + _widthAnimMs - now)
                : Math.Max(0, _expandAtMs - now) + ExpandDurationMs;
            _collapseAtMs = now + remaining + (long)(_holdSeconds * 1000);
        }
    }

    private void BeginShow(long now)
    {
        _shown = true;
        _expanded = false;
        _expanding = false;
        _collapsing = false;
        _widthAnimating = false;
        _currentWidth = CollapsedWidthDip;

        try
        {
            ResetRootVisual();
            TextHost.Visibility = Visibility.Collapsed;
            TextHost.Opacity = 0;
            ApplyBounds(CollapsedWidthDip);
            WindowChrome.ShowNoActivate(this, alreadyShown: false);
            ApplyShell();
            ApplyBounds(CollapsedWidthDip);
        }
        catch
        {
            // 忽略，仍继续状态机
        }

        AnimateIconIn();
        _expandAtMs = now + ExpandDelayMs;
        _collapseAtMs = _sticky ? long.MaxValue : now + ExpandDelayMs + ExpandDurationMs + (long)(_holdSeconds * 1000);
        if (!_tickRunning)
        {
            _tickRunning = true;
            _tick.Start();
        }
    }

    private void ApplyShell()
    {
        if (_shellApplied) return;
        _shellApplied = true;
        try
        {
            // Win11 用 DWM 抗锯齿圆角代替 GDI 二值 Region，消除流体云圆角锯齿；Win10 仍回退 Region。
            WindowChrome.MakeBorderless(this, noActivate: true,
                cornerPreference: WindowChrome.SupportsDwmRounding ? 2 : 1);
            _glass = GlassBackdrop.Apply(this, false);
            _glass?.UpdateFrost();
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

    private void OnTick(DispatcherQueueTimer sender, object args)
    {
        var now = Environment.TickCount64;
        if (!_shown)
        {
            StopTick();
            return;
        }

        // ClassIsland 顶栏出现/消失/换位置后，最多 1 秒内重新对齐流体云纵向位置。
        if (now - _lastOverlapCheckMs >= 1000)
        {
            _lastOverlapCheckMs = now;
            var before = _ciOffsetDip;
            ApplyBounds(_currentWidth);
            if (Math.Abs(before - _ciOffsetDip) > 0.5)
            {
                // 位置已在 ApplyBounds 中更新
            }
        }

        if (_collapsing)
        {
            var raw = Math.Clamp((now - _collapseAnimStartMs) / (double)CollapseDurationMs, 0.0, 1.0);
            var eased = raw * raw;
            try
            {
                var visual = ElementCompositionPreview.GetElementVisual(Root);
                visual.Offset = new Vector3(0, (float)(-66.0 * eased), 0);
                visual.Opacity = (float)(1.0 - raw);
            }
            catch
            {
                // 忽略
            }

            if (raw >= 1.0)
            {
                HideNow();
            }
            return;
        }

        if (_widthAnimating)
        {
            var raw = Math.Clamp((now - _widthAnimStartMs) / (double)_widthAnimMs, 0.0, 1.0);
            const double c1 = 1.22;
            const double c3 = c1 + 1.0;
            var t = raw - 1.0;
            var eased = 1.0 + c3 * t * t * t + c1 * t * t;
            _currentWidth = _widthFrom + (_widthTo - _widthFrom) * eased;
            ApplyBounds(_currentWidth);

            if (raw >= 1.0)
            {
                _currentWidth = _widthTo;
                ApplyBounds(_currentWidth);
                _widthAnimating = false;
                if (_expanding)
                {
                    _expanding = false;
                    _expanded = true;
                    if (!_sticky && _collapseAtMs == long.MaxValue)
                    {
                        _collapseAtMs = now + (long)(_holdSeconds * 1000);
                    }
                }
            }
        }

        if (!_expanding && !_expanded && now >= _expandAtMs)
        {
            BeginExpand(now);
        }

        if (_expanded && !_widthAnimating && now >= _collapseAtMs)
        {
            BeginCollapse(now);
        }
    }

    private void BeginExpand(long now)
    {
        _expanding = true;
        _expanded = false;
        TextHost.Visibility = Visibility.Visible;
        TextHost.Opacity = 1;

        var target = MeasureTargetWidth();
        StartWidthAnimation(_currentWidth, target, ExpandDurationMs, now);

        if (_sticky)
        {
            _collapseAtMs = long.MaxValue;
        }
        else if (_collapseAtMs == long.MaxValue || _collapseAtMs < now)
        {
            _collapseAtMs = now + ExpandDurationMs + (long)(_holdSeconds * 1000);
        }
    }

    private void StartWidthAnimation(double from, double to, int durationMs, long now)
    {
        _widthFrom = from;
        _widthTo = to;
        _widthAnimStartMs = now;
        _widthAnimMs = Math.Max(60, durationMs);
        _widthAnimating = true;
    }

    private double MeasureTargetWidth()
    {
        try
        {
            TextHost.Visibility = Visibility.Visible;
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

    private void ApplyBounds(double widthDip)
    {
        try
        {
            var scale = WindowChrome.GetScale(this);
            var widthPx = Math.Max(1, (int)Math.Round(widthDip * scale));
            var heightPx = Math.Max(1, (int)Math.Round(HeightDip * scale));
            var work = WindowChrome.WorkArea(this);
            var x = work.X + (work.Width - widthPx) / 2;

            // 与 ClassIsland 共存：不接管、不隐藏 CI，只在它的顶部主栏占据屏幕顶端时把流体云下移到其下方。
            if (AppSettings.Current.AvoidClassIslandOverlap)
            {
                var ci = ClassIslandOverlayDetector.GetTopBarRect();
                if (ci is not null)
                {
                    var ciTopInWork = (ci.Value.Top - work.Y) / scale;
                    var ciBottomInWork = (ci.Value.Bottom - work.Y) / scale;
                    // 只避让贴近屏幕顶部的横条；若 CI 被拖到窗口中部，不跟随。
                    if (ciTopInWork >= -8 && ciTopInWork <= 140 && ciBottomInWork > 0)
                    {
                        _ciOffsetDip = Math.Clamp(ciBottomInWork + 8.0, TopMarginDip, 260);
                    }
                    else
                    {
                        _ciOffsetDip = TopMarginDip;
                    }
                }
                else
                {
                    _ciOffsetDip = TopMarginDip;
                }
            }
            else
            {
                _ciOffsetDip = TopMarginDip;
            }

            var y = work.Y + (int)Math.Round(_ciOffsetDip * scale);
            var rect = new Windows.Graphics.RectInt32(x, y, widthPx, heightPx);
            var radiusPx = (int)Math.Round(_radiusDip * scale);
            WindowChrome.SetBounds(this, rect, radiusPx, updateRegion: !WindowChrome.SupportsDwmRounding);
        }
        catch
        {
            // 忽略
        }
    }

    private void BeginCollapse(long now)
    {
        _collapsing = true;
        _expanding = false;
        _expanded = false;
        _widthAnimating = false;
        _collapseAnimStartMs = now;
    }

    private void HideNow()
    {
        StopTick();
        _shown = false;
        _collapsing = false;
        _expanded = false;
        _expanding = false;
        _widthAnimating = false;
        _sticky = false;
        _collapseAtMs = long.MaxValue;
        try { AppWindow.Hide(); } catch { }
        ResetRootVisual();
        TextHost.Visibility = Visibility.Collapsed;
        TextHost.Opacity = 0;
        _currentWidth = CollapsedWidthDip;
        FluidCloudService.NotifyHidden();
    }

    private void StopTick()
    {
        if (!_tickRunning) return;
        _tickRunning = false;
        try { _tick.Stop(); } catch { }
    }
}