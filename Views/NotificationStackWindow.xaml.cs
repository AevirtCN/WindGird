using System.Numerics;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using WindGird.UI.Services;
using WindGird.UI.Services.Wpf;

namespace WindGird.UI.Views;

/// <summary>
/// 唯一的右下角通知窗口：内部用一个 Canvas 按类别摆放堆叠卡片，
/// 窗口自身始终只占一列宽度，最多五类卡片，不会因为事件变多而铺满屏幕。
/// </summary>
public sealed partial class NotificationStackWindow : Window
{
    private const double WindowWidthDip = 396;
    private const double PaddingDip = 12;
    private const double GapDip = 10;
    private const double EdgeMarginDip = 16;
    private const int RadiusDip = 24;
    private const int SoloRadiusDip = 18;

    private readonly Dictionary<NotificationCategory, NotificationGroupView> _views = new();
    private readonly Dictionary<NotificationGroupView, double> _targetY = new();
    private readonly Brush _shellBrush;
    private readonly Brush _shellBorderBrush;
    private readonly SolidColorBrush _transparentBrush = new(Color.FromArgb(0, 255, 255, 255));
    private bool _shown;
    private bool _backdropApplied;
    private double _lastHeightDip;
    private GlassBackdrop? _glass;

    public event Action? HideRequested;

    public NotificationStackWindow()
    {
        InitializeComponent();
        _shellBrush = Shell.Background;
        _shellBorderBrush = Shell.BorderBrush;
        try
        {
            Root.Loaded += (_, _) => ApplyShell();
        }
        catch
        {
            // 忽略
        }
        GlassTheme.Changed += OnGlassThemeChanged;
        GlassTheme.FrostChanged += OnGlassFrostChanged;
    }

    private void OnGlassThemeChanged()
    {
        try
        {
            Shell.CornerRadius = new CornerRadius(GlassTheme.Other(24));
            Glow.CornerRadius = new CornerRadius(GlassTheme.Other(24));
        }
        catch
        {
            // 忽略
        }
    }

    private void OnGlassFrostChanged()
    {
        try { _glass?.UpdateFrost(); } catch { }
    }

    private void ApplyShell()
    {
        if (_backdropApplied) return;
        _backdropApplied = true;
        try
        {
            WindowChrome.MakeBorderless(this, noActivate: true);
            _glass = GlassBackdrop.Apply(this, false);
            _glass?.UpdateFrost();
        }
        catch
        {
            // 忽略玻璃失败，仍显示浅色玻璃样式
        }
    }

    public void OnItemsChanged(NotificationGroup group, AppNotification? createdItem,
        bool created, bool merged, bool removed, bool groupNowEmpty = false)
    {
        if (_views.TryGetValue(group.Category, out var maybeExiting) && (maybeExiting.Tag as string) == "exiting")
        {
            GroupCanvas.Children.Remove(maybeExiting);
            _views.Remove(group.Category);
            _targetY.Remove(maybeExiting);
        }

        if (!_views.TryGetValue(group.Category, out var view))
        {
            if (group.Items.Count == 0 || group.Top is null) return;
            view = new NotificationGroupView(group.Category);
            _views[group.Category] = view;
            GroupCanvas.Children.Add(view);
            view.SetGroup(group, animateTopChange:true, badgeIncreased:createdItem is not null);
            Relayout(animate:true);
            view.PlayEnter();
            return;
        }

        if (removed && groupNowEmpty)
        {
            if (view.Tag as string == "exiting") return;
            view.Tag = "exiting";
            view.PlayExit(() =>
            {
                GroupCanvas.Children.Remove(view);
                if (_views.TryGetValue(group.Category, out var current) && ReferenceEquals(current, view))
                {
                    _views.Remove(group.Category);
                }
                _targetY.Remove(view);
                if (_views.Count == 0)
                {
                    _targetY.Clear();
                    try { GroupCanvas.Children.Clear(); } catch { }
                    HideRequested?.Invoke();
                    return;
                }
                Relayout(animate:true);
            });
            return;
        }

        if (merged)
        {
            view.RefreshOnly(group, true);
            return;
        }

        view.SetGroup(group, animateTopChange:createdItem is not null || removed, badgeIncreased:createdItem is not null);
        Relayout(animate:true);
    }

    private void Relayout(bool animate)
    {
        var ordered = _views.Values
            .Where(v => (v.Tag as string) != "exiting")
            .OrderBy(v => v.SortKey)
            .ToList();
        if (ordered.Count == 0)
        {
            if (_views.Count == 0)
            {
                HideRequested?.Invoke();
            }
            return;
        }

        // 只有一个类别（包含单条通知）时不再套外层“收纳栏”，避免卡片外面再大一圈造成双层观感；
        // 多类别时保留外层收纳玻璃底，把不同类别的堆叠归在一起。
        var showShelf = ordered.Count >= 2;
        if (showShelf)
        {
            Shell.Background = _shellBrush;
            Shell.BorderBrush = _shellBorderBrush;
            Shell.BorderThickness = new Thickness(1);
            Shell.CornerRadius = new CornerRadius(GlassTheme.Other(24));
            Glow.Visibility = Visibility.Visible;
            GroupCanvas.Margin = new Thickness(PaddingDip);
        }
        else
        {
            Shell.Background = _transparentBrush;
            Shell.BorderBrush = _transparentBrush;
            Shell.BorderThickness = new Thickness(0);
            Shell.CornerRadius = new CornerRadius(GlassTheme.Other(18));
            Glow.Visibility = Visibility.Collapsed;
            GroupCanvas.Margin = new Thickness(0);
        }

        double y = 0;
        double maxWidth = 0;
        foreach (var view in ordered)
        {
            var solo = !showShelf && ordered.Count == 1 && view.ItemCount <= 1;
            view.SetSolo(solo);
            maxWidth = Math.Max(maxWidth, NotificationGroupView.ViewWidth);
            if (_targetY.TryGetValue(view, out var oldY))
            {
                _targetY[view] = y;
                Canvas.SetTop(view, y);
                if (animate && Math.Abs(oldY - y) > 0.5)
                {
                    AnimateShift(view, (float)(oldY - y));
                }
            }
            else
            {
                _targetY[view] = y;
                Canvas.SetTop(view, y);
            }
            y += view.ViewHeight + GapDip;
        }

        var contentHeight = Math.Max(0, y - GapDip);
        var pad = showShelf ? PaddingDip : 0;
        var totalHeight = contentHeight + pad * 2;
        var windowWidth = showShelf ? WindowWidthDip : NotificationGroupView.ViewWidth;
        var radius = showShelf ? (int)Math.Round(GlassTheme.Other(24)) : (int)Math.Round(GlassTheme.Other(18));
        GroupCanvas.Height = contentHeight;
        Root.Width = windowWidth;
        Root.Height = totalHeight;
        Shell.Height = totalHeight;
        GroupCanvas.Width = maxWidth;

        ShowOrUpdateWindow(totalHeight, windowWidth, radius);
    }

    private void AnimateShift(NotificationGroupView view, float deltaY)
    {
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(view);
            var compositor = visual.Compositor;
            var from = new Vector3(0, deltaY, 0);
            visual.Offset = from;
            var anim = compositor.CreateVector3KeyFrameAnimation();
            var ease = compositor.CreateCubicBezierEasingFunction(new Vector2(0.16f, 1f), new Vector2(0.3f, 1f));
            anim.InsertKeyFrame(0f, from);
            anim.InsertKeyFrame(1f, Vector3.Zero, ease);
            anim.Duration = TimeSpan.FromMilliseconds(340);
            visual.StartAnimation("Offset", anim);
        }
        catch
        {
            // 忽略动画失败
        }
    }

    private void ShowOrUpdateWindow(double heightDip, double widthDip, int radiusDip)
    {
        try
        {
            var scale = WindowChrome.GetScale(this);
            var widthPx = Math.Max(1, (int)Math.Round(widthDip * scale));
            var heightPx = Math.Max(1, (int)Math.Round(heightDip * scale));
            var work = WindowChrome.WorkArea(this);
            var margin = (int)Math.Round(EdgeMarginDip * scale);
            var x = work.X + work.Width - widthPx - margin;
            var y = work.Y + work.Height - heightPx - margin;
            var rect = new Windows.Graphics.RectInt32(x, y, widthPx, heightPx);
            var radiusPx = (int)Math.Round(radiusDip * scale);

            if (!_shown)
            {
                _shown = true;
                WindowChrome.ShowNoActivate(this, alreadyShown: false);
                ApplyShell();
            }

            WindowChrome.SetBounds(this, rect, radiusPx);
            _lastHeightDip = heightDip;
        }
        catch
        {
            // 忽略定位异常
        }
    }

    public void HideWindow()
    {
        _shown = false;
        try { AppWindow.Hide(); } catch { }
    }
}