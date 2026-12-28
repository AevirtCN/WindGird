using System.Numerics;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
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

    private readonly Dictionary<NotificationCategory, NotificationGroupView> _views = new();
    private readonly Dictionary<NotificationGroupView, double> _targetY = new();
    private bool _shown;
    private bool _backdropApplied;
    private double _lastHeightDip;

    public event Action? HideRequested;

    public NotificationStackWindow()
    {
        InitializeComponent();
        try
        {
            Root.Loaded += (_, _) => ApplyShell();
        }
        catch
        {
            // 忽略
        }
    }

    private void ApplyShell()
    {
        if (_backdropApplied) return;
        _backdropApplied = true;
        try
        {
            WindowChrome.MakeBorderless(this, noActivate: true);
            GlassBackdrop.Apply(this, false);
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

        double y = 0;
        double maxWidth = 0;
        foreach (var view in ordered)
        {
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
        var totalHeight = contentHeight + PaddingDip * 2;
        GroupCanvas.Height = contentHeight;
        Root.Height = totalHeight;
        Shell.Height = totalHeight;
        GroupCanvas.Width = maxWidth;

        ShowOrUpdateWindow(totalHeight);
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

    private void ShowOrUpdateWindow(double heightDip)
    {
        try
        {
            var scale = WindowChrome.GetScale(this);
            var widthPx = Math.Max(1, (int)Math.Round(WindowWidthDip * scale));
            var heightPx = Math.Max(1, (int)Math.Round(heightDip * scale));
            var work = WindowChrome.WorkArea(this);
            var margin = (int)Math.Round(EdgeMarginDip * scale);
            var x = work.X + work.Width - widthPx - margin;
            var y = work.Y + work.Height - heightPx - margin;
            var rect = new Windows.Graphics.RectInt32(x, y, widthPx, heightPx);
            var radiusPx = (int)Math.Round(RadiusDip * scale);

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