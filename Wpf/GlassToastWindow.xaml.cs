using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace WindGird.Wpf;

public partial class GlassToastWindow : Window
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(6.5) };
    private readonly Action? _action;
    private readonly Action<GlassToastWindow>? _closed;

    public GlassToastWindow(string title, string body, string kind, string? actionText, Action? action,
        Action<GlassToastWindow>? closed = null)
    {
        InitializeComponent();
        _action = action;
        _closed = closed;
        GlassWindowHelper.Apply(this);

        TitleText.Text = title;
        BodyText.Text = body;
        if (!string.IsNullOrWhiteSpace(actionText) && action is not null)
        {
            ActionButton.Content = actionText;
            ActionButton.Visibility = Visibility.Visible;
        }

        switch (kind)
        {
            case "danger":
            case "malicious":
                AccentBar.Background = new SolidColorBrush(Color.FromRgb(220, 58, 58));
                IconText.Text = "!";
                IconText.Foreground = new SolidColorBrush(Color.FromRgb(214, 52, 52));
                IconBadge.Background = new SolidColorBrush(Color.FromArgb(40, 220, 58, 58));
                break;
            case "warning":
                AccentBar.Background = new SolidColorBrush(Color.FromRgb(235, 150, 40));
                IconText.Text = "!";
                IconText.Foreground = new SolidColorBrush(Color.FromRgb(205, 125, 20));
                IconBadge.Background = new SolidColorBrush(Color.FromArgb(40, 235, 150, 40));
                break;
            case "clean":
                AccentBar.Background = new SolidColorBrush(Color.FromRgb(36, 170, 110));
                IconText.Text = "✓";
                IconText.Foreground = new SolidColorBrush(Color.FromRgb(30, 150, 96));
                IconBadge.Background = new SolidColorBrush(Color.FromArgb(40, 36, 170, 110));
                break;
            default:
                AccentBar.Background = (Brush)FindResource("AccentGlass");
                IconText.Text = "i";
                break;
        }

        _timer.Tick += (_, _) => Dismiss();
        Loaded += (_, _) =>
        {
            var wa = SystemParameters.WorkArea;
            Left = wa.Right - ActualWidth - 8;
            Top = wa.Bottom - ActualHeight - 8;
            Opacity = 0;
            var slide = new DoubleAnimation(24, 0, TimeSpan.FromMilliseconds(360))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220)));
            RenderTransform = new TranslateTransform();
            ((TranslateTransform)RenderTransform).BeginAnimation(TranslateTransform.YProperty, slide);
            _timer.Start();
        };
        Closed += (_, _) => _closed?.Invoke(this);
    }

    public void Reposition(int stackIndex)
    {
        var wa = SystemParameters.WorkArea;
        Left = wa.Right - ActualWidth - 8;
        Top = wa.Bottom - ActualHeight - 8 - stackIndex * (ActualHeight - 4);
    }

    public void Dismiss()
    {
        _timer.Stop();
        var fade = new DoubleAnimation(Opacity, 0, TimeSpan.FromMilliseconds(180));
        fade.Completed += (_, _) => Close();
        BeginAnimation(OpacityProperty, fade);
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Dismiss();

    private void Action_Click(object sender, RoutedEventArgs e)
    {
        try { _action?.Invoke(); } catch { }
        Dismiss();
    }
}