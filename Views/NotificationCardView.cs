using System.Numerics;
using Microsoft.UI.Composition;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.UI;
using WindGird.UI.Services;
using WindGird.UI.Services.Wpf;

namespace WindGird.UI.Views;

/// <summary>
/// 一类通知的堆叠卡片：最多显示三层（最新卡片 + 两张后景边缘），左上角是动态数量角标。
/// 只使用一个固定大小的视觉单元，所以同类别事件再多也不会把屏幕堆满。
/// </summary>
public sealed class NotificationGroupView : Grid
{
    public const double ViewWidth = 372;
    private const double TopPeek = 14;
    private const double NormalCardHeight = 84;
    private const double PromptCardHeight = 138;

    private static readonly Dictionary<string, SvgImageSource> IconCache = new();
    private static readonly FontFamily UiFont = new("Microsoft YaHei UI");

    private readonly NotificationCategory _category;
    private readonly bool _isPrompt;
    private readonly double _cardHeight;
    private readonly Border _ghost2;
    private readonly Border _ghost1;
    private readonly Border _card;
    private readonly Grid _cardLayer;
    private readonly Grid _contentRoot;
    private readonly Border _iconBadge;
    private readonly Image _iconImage;
    private readonly TextBlock _titleText;
    private readonly TextBlock _bodyText;
    private readonly Border _badge;
    private readonly TextBlock _badgeText;
    private readonly Button _actionButton;
    private readonly Button _primaryButton;
    private readonly Button _secondaryButton;
    private readonly SolidColorBrush _accentBrush;
    private AppNotification? _item;
    private bool _exiting;
    private bool _solo;
    private int _itemCount;

    public NotificationCategory Category => _category;
    public int ItemCount => _itemCount;
    public double ViewHeight => _solo ? _cardHeight : TopPeek + _cardHeight;
    public string SortKey => _category switch
    {
        NotificationCategory.Prompt => "0",
        NotificationCategory.Block => "1",
        NotificationCategory.Quarantine => "2",
        NotificationCategory.Scan => "3",
        _ => "4",
    };

    public NotificationGroupView(NotificationCategory category)
    {
        _category = category;
        _isPrompt = category == NotificationCategory.Prompt;
        _cardHeight = _isPrompt ? PromptCardHeight : NormalCardHeight;
        Width = ViewWidth;
        Height = ViewHeight;
        HorizontalAlignment = HorizontalAlignment.Left;
        VerticalAlignment = VerticalAlignment.Top;

        (_accentBrush, _) = AccentFor(category);

        _ghost2 = MakeGhost(334, _cardHeight, 0.72, 0);
        _ghost1 = MakeGhost(353, _cardHeight, 0.86, 7);
        Children.Add(_ghost2);
        Children.Add(_ghost1);

        _cardLayer = new Grid
        {
            Width = ViewWidth,
            Height = _cardHeight,
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, TopPeek, 0, 0),
        };
        Children.Add(_cardLayer);

        _card = new Border
        {
            CornerRadius = new CornerRadius(GlassTheme.Other(18)),
            BorderThickness = new Thickness(1),
            Background = new SolidColorBrush(Color.FromArgb(132, 255, 255, 255)),
            BorderBrush = new SolidColorBrush(Color.FromArgb(185, 255, 255, 255)),
        };
        _cardLayer.Children.Add(_card);

        var root = new Grid
        {
            Padding = new Thickness(12, 11, 10, 10),
        };
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        _card.Child = root;

        _iconBadge = new Border
        {
            Width = 38,
            Height = 38,
            CornerRadius = new CornerRadius(GlassTheme.Other(13)),
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 0, 10, 0),
        };
        _iconImage = new Image
        {
            Width = 22,
            Height = 22,
            Stretch = Stretch.Uniform,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _iconBadge.Child = _iconImage;
        root.Children.Add(_iconBadge);

        _contentRoot = new Grid { VerticalAlignment = VerticalAlignment.Center };
        _contentRoot.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _contentRoot.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        if (_isPrompt)
        {
            _contentRoot.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        }
        Grid.SetColumn(_contentRoot, 1);
        root.Children.Add(_contentRoot);

        _titleText = new TextBlock
        {
            FontFamily = UiFont,
            FontSize = 13,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromArgb(255, 15, 23, 42)),
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        _contentRoot.Children.Add(_titleText);

        _bodyText = new TextBlock
        {
            FontFamily = UiFont,
            FontSize = 11.5,
            Foreground = new SolidColorBrush(Color.FromArgb(255, 71, 85, 105)),
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 16,
            MaxHeight = _isPrompt ? 48 : 34,
            Margin = new Thickness(0, 2, 0, 0),
        };
        Grid.SetRow(_bodyText, 1);
        _contentRoot.Children.Add(_bodyText);

        _actionButton = new Button
        {
            Content = "查看",
            FontFamily = UiFont,
            FontSize = 11,
            Padding = new Thickness(10, 4, 10, 4),
            CornerRadius = new CornerRadius(GlassTheme.Other(10)),
            Foreground = new SolidColorBrush(Color.FromArgb(255, 30, 64, 175)),
            Background = new SolidColorBrush(Color.FromArgb(36, 255, 255, 255)),
            BorderBrush = new SolidColorBrush(Color.FromArgb(90, 255, 255, 255)),
            BorderThickness = new Thickness(1),
            Visibility = Visibility.Collapsed,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 0, 0, 0),
        };
        _actionButton.Click += (_, _) =>
        {
            if (_item is not null) NotificationCenter.InvokeAction(_item);
        };
        Grid.SetColumn(_actionButton, 2);
        root.Children.Add(_actionButton);

        if (_isPrompt)
        {
            var buttons = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Spacing = 8,
                Margin = new Thickness(0, 8, 0, 0),
            };
            _primaryButton = MakeActionButton("允许继续", Color.FromArgb(255, 37, 99, 235), Color.FromArgb(255, 255, 255, 255), primary: true);
            _secondaryButton = MakeActionButton("阻止删除", Color.FromArgb(34, 239, 68, 68), Color.FromArgb(255, 185, 28, 28), primary: false);
            _primaryButton.Click += (_, _) =>
            {
                if (_item is not null) NotificationCenter.Choose(_item, true);
            };
            _secondaryButton.Click += (_, _) =>
            {
                if (_item is not null) NotificationCenter.Choose(_item, false);
            };
            buttons.Children.Add(_primaryButton);
            buttons.Children.Add(_secondaryButton);
            Grid.SetRow(buttons, 2);
            _contentRoot.Children.Add(buttons);
        }

        _badge = new Border
        {
            MinWidth = 23,
            Height = 23,
            CornerRadius = new CornerRadius(GlassTheme.Other(11.5)),
            Padding = new Thickness(5, 0, 5, 0),
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(8, 5, 0, 0),
            Background = _accentBrush,
            BorderBrush = new SolidColorBrush(Color.FromArgb(200, 255, 255, 255)),
            BorderThickness = new Thickness(1.2),
            Child = _badgeText = new TextBlock
            {
                FontFamily = UiFont,
                FontSize = 11,
                FontWeight = Microsoft.UI.Text.FontWeights.Bold,
                Foreground = new SolidColorBrush(Color.FromArgb(255, 255, 255, 255)),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Text = "1",
            },
        };
        Canvas.SetZIndex(_badge, 10);
        _cardLayer.Children.Add(_badge);
    }

    private Button MakeActionButton(string text, Color background, Color foreground, bool primary)
    {
        return new Button
        {
            Content = text,
            FontFamily = UiFont,
            FontSize = 11,
            FontWeight = primary ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal,
            Padding = new Thickness(12, 4, 12, 4),
            CornerRadius = new CornerRadius(GlassTheme.Other(10)),
            Background = new SolidColorBrush(background),
            Foreground = new SolidColorBrush(foreground),
            BorderBrush = new SolidColorBrush(Color.FromArgb(70, 255, 255, 255)),
            BorderThickness = new Thickness(1),
            HorizontalAlignment = HorizontalAlignment.Left,
        };
    }

    private static Border MakeGhost(double width, double height, double opacity, double top)
    {
        return new Border
        {
            Width = width,
            Height = height,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, top, 0, 0),
            CornerRadius = new CornerRadius(GlassTheme.Other(18)),
            Background = new SolidColorBrush(Color.FromArgb(58, 255, 255, 255)),
            BorderBrush = new SolidColorBrush(Color.FromArgb(105, 255, 255, 255)),
            BorderThickness = new Thickness(1),
            Opacity = 0,
            IsHitTestVisible = false,
        };
    }

    private static (SolidColorBrush Accent, SolidColorBrush BadgeBackground) AccentFor(NotificationCategory category)
    {
        Color c1, c2;
        switch (category)
        {
            case NotificationCategory.Prompt:
                c1 = Color.FromArgb(255, 245, 158, 11);
                c2 = Color.FromArgb(255, 234, 88, 12);
                break;
            case NotificationCategory.Block:
                c1 = Color.FromArgb(255, 239, 68, 68);
                c2 = Color.FromArgb(255, 190, 18, 60);
                break;
            case NotificationCategory.Quarantine:
                c1 = Color.FromArgb(255, 139, 92, 246);
                c2 = Color.FromArgb(255, 109, 40, 217);
                break;
            case NotificationCategory.Scan:
                c1 = Color.FromArgb(255, 59, 130, 246);
                c2 = Color.FromArgb(255, 29, 78, 216);
                break;
            default:
                c1 = Color.FromArgb(255, 14, 165, 233);
                c2 = Color.FromArgb(255, 2, 132, 199);
                break;
        }

        var gradient = new LinearGradientBrush
        {
            StartPoint = new Windows.Foundation.Point(0, 0),
            EndPoint = new Windows.Foundation.Point(1, 1),
        };
        gradient.GradientStops.Add(new GradientStop { Color = c1, Offset = 0 });
        gradient.GradientStops.Add(new GradientStop { Color = c2, Offset = 1 });
        return (new SolidColorBrush(c1), new SolidColorBrush(c2));
    }

    public void SetGroup(NotificationGroup group, bool animateTopChange, bool badgeIncreased)
    {
        if (_exiting) return;
        var count = group.Items.Count;
        _itemCount = count;
        var top = group.Top;
        if (top is null) return;

        var previousTop = _item;
        _item = top;

        // 数量角标
        _badgeText.Text = count.ToString();
        AnimateBadge(badgeIncreased && previousTop?.Id != top.Id);

        // 后景堆叠深度
        var showGhost1 = count >= 2;
        var showGhost2 = count >= 3;
        AnimateScalar(_ghost1, "Opacity", showGhost1 ? 1 : 0, 240);
        AnimateScalar(_ghost2, "Opacity", showGhost2 ? 1 : 0, 240);
        if (animateTopChange)
        {
            AnimateOffset(_ghost1, new Vector3(0, 7, 0), new Vector3(0, showGhost1 ? 0 : 7, 0), 360, true);
            AnimateOffset(_ghost2, new Vector3(0, 9, 0), new Vector3(0, showGhost2 ? 0 : 9, 0), 420, true);
        }

        var iconFile = IconFileFor(top);
        _iconImage.Source = GetIcon(iconFile);
        var color = KindAccent(top);
        _iconBadge.Background = new SolidColorBrush(color);

        _titleText.Text = top.Title;
        _bodyText.Text = top.Body;

        if (_isPrompt)
        {
            _primaryButton.Content = string.IsNullOrWhiteSpace(top.ActionText) ? "允许继续" : top.ActionText;
            _secondaryButton.Content = string.IsNullOrWhiteSpace(top.SecondaryText) ? "阻止删除" : top.SecondaryText;
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(top.ActionText) && top.Action is not null)
            {
                _actionButton.Content = top.ActionText;
                _actionButton.Visibility = Visibility.Visible;
            }
            else
            {
                _actionButton.Visibility = Visibility.Collapsed;
            }
        }

        if (animateTopChange)
        {
            AnimateOffset(_contentRoot, new Vector3(0, 13, 0), Vector3.Zero, 300, false);
            AnimateScalar(_contentRoot, "Opacity", 1f, 210, from: 0.25f);
            AnimateScale(_cardLayer, 0.975f, 1f, 260);
        }
    }

    public void SetSolo(bool solo)
    {
        if (_solo == solo) return;
        _solo = solo;
        Height = ViewHeight;
        _cardLayer.Margin = new Thickness(0, solo ? 0 : TopPeek, 0, 0);
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(_cardLayer);
            visual.CenterPoint = new Vector3((float)ViewWidth / 2f, (float)(_cardHeight / 2f), 0);
        }
        catch
        {
            // 忽略
        }
    }

    public void PlayEnter()
    {
        var visual = ElementCompositionPreview.GetElementVisual(_cardLayer);
        visual.Offset = new Vector3(34, 10, 0);
        visual.Opacity = 0;
        AnimateOffset(_cardLayer, new Vector3(34, 10, 0), Vector3.Zero, 460, true);
        AnimateScalar(_cardLayer, "Opacity", 1f, 220, from: 0f);
        AnimateScale(_cardLayer, 0.90f, 1f, 460);
    }

    public void PlayExit(Action done)
    {
        if (_exiting) return;
        _exiting = true;
        AnimateOffset(_cardLayer, Vector3.Zero, new Vector3(46, -8, 0), 210, false);
        AnimateScalar(_cardLayer, "Opacity", 0f, 190, from: 1f);
        AnimateScale(_cardLayer, 1f, 0.94f, 210);
        var timer = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread()!.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(220);
        timer.IsRepeating = false;
        timer.Tick += (_, _) =>
        {
            timer.Stop();
            done();
        };
        timer.Start();
    }

    public void RefreshOnly(NotificationGroup group, bool merged)
    {
        if (_exiting) return;
        _item = group.Top;
        _itemCount = group.Items.Count;
        if (_item is null) return;
        _titleText.Text = _item.Title;
        _bodyText.Text = _item.Body;
        _badgeText.Text = group.Items.Count.ToString();
        AnimateBadge(false);
        AnimateScale(_cardLayer, 0.985f, 1f, 220);
        AnimateOffset(_contentRoot, new Vector3(0, 6, 0), Vector3.Zero, 220, false);
    }

    private string IconFileFor(AppNotification item)
    {
        switch (_category)
        {
            case NotificationCategory.Prompt:
                return "notify-prompt.svg";
            case NotificationCategory.Block:
                return "notify-block.svg";
            case NotificationCategory.Quarantine:
                return "notify-quarantine.svg";
            case NotificationCategory.Scan:
                return "notify-scan.svg";
        }

        return item.Kind switch
        {
            NotificationKind.Danger or NotificationKind.Warning => "notify-warning.svg",
            NotificationKind.Clean => "notify-clean.svg",
            _ => "notify-info.svg",
        };
    }

    private static Color KindAccent(AppNotification item)
    {
        return item.Kind switch
        {
            NotificationKind.Danger => Color.FromArgb(255, 220, 38, 38),
            NotificationKind.Warning => Color.FromArgb(255, 217, 119, 6),
            NotificationKind.Clean => Color.FromArgb(255, 22, 163, 74),
            _ => Color.FromArgb(255, 37, 99, 235),
        };
    }

    private static SvgImageSource GetIcon(string file)
    {
        if (IconCache.TryGetValue(file, out var source)) return source;
        source = new SvgImageSource(new Uri($"ms-appx:///Assets/Icons/{file}"));
        IconCache[file] = source;
        return source;
    }

    private void AnimateBadge(bool increased)
    {
        var visual = ElementCompositionPreview.GetElementVisual(_badge);
        visual.CenterPoint = new Vector3(12f, 11.5f, 0);
        var anim = visual.Compositor.CreateVector3KeyFrameAnimation();
        var ease = visual.Compositor.CreateCubicBezierEasingFunction(new Vector2(0.16f, 1f), new Vector2(0.3f, 1f));
        var start = increased ? 1.42f : 0.72f;
        anim.InsertKeyFrame(0f, new Vector3(start, start, 1f));
        anim.InsertKeyFrame(1f, Vector3.One, ease);
        anim.Duration = TimeSpan.FromMilliseconds(360);
        visual.StartAnimation("Scale", anim);
    }

    private static void AnimateOffset(UIElement element, Vector3 from, Vector3 to, int ms, bool overshoot)
    {
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(element);
            var compositor = visual.Compositor;
            visual.Offset = from;
            var anim = compositor.CreateVector3KeyFrameAnimation();
            var ease = compositor.CreateCubicBezierEasingFunction(new Vector2(0.16f, 1f), new Vector2(0.3f, 1f));
            anim.InsertKeyFrame(0f, from);
            if (overshoot)
            {
                var over = to + new Vector3(0, -3.5f, 0);
                anim.InsertKeyFrame(0.76f, over, ease);
                anim.InsertKeyFrame(1f, to, ease);
            }
            else
            {
                anim.InsertKeyFrame(1f, to, ease);
            }
            anim.Duration = TimeSpan.FromMilliseconds(ms);
            visual.StartAnimation("Offset", anim);
        }
        catch
        {
            // 动画失败不影响内容显示
        }
    }

    private static void AnimateScalar(UIElement element, string property, float to, int ms, float? from = null)
    {
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(element);
            var compositor = visual.Compositor;
            var anim = compositor.CreateScalarKeyFrameAnimation();
            var ease = compositor.CreateCubicBezierEasingFunction(new Vector2(0.16f, 1f), new Vector2(0.3f, 1f));
            if (from is { } f) anim.InsertKeyFrame(0f, f);
            anim.InsertKeyFrame(1f, to, ease);
            anim.Duration = TimeSpan.FromMilliseconds(ms);
            visual.StartAnimation(property, anim);
        }
        catch
        {
            // 忽略动画异常
        }
    }

    private void AnimateScale(UIElement element, float from, float to, int ms)
    {
        try
        {
            var visual = ElementCompositionPreview.GetElementVisual(element);
            visual.CenterPoint = new Vector3((float)ViewWidth / 2f, (float)(_cardHeight / 2f), 0);
            var anim = visual.Compositor.CreateVector3KeyFrameAnimation();
            var ease = visual.Compositor.CreateCubicBezierEasingFunction(new Vector2(0.16f, 1f), new Vector2(0.3f, 1f));
            anim.InsertKeyFrame(0f, new Vector3(from, from, 1f));
            anim.InsertKeyFrame(1f, new Vector3(to, to, 1f), ease);
            anim.Duration = TimeSpan.FromMilliseconds(ms);
            visual.StartAnimation("Scale", anim);
        }
        catch
        {
            // 忽略动画异常
        }
    }
}