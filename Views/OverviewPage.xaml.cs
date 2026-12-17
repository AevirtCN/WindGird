using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Microsoft.UI.Xaml.Media;
using WindGird.UI.Services.Security;
using WindGird.UI.ViewModels;

namespace WindGird.UI.Views;

public sealed partial class OverviewPage : Page
{
    public OverviewViewModel ViewModel { get; } = new();

    public OverviewPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        ViewModel.Refresh();
        RefreshHealthCard();
    }

    private void RefreshHealthCard()
    {
        var report = SystemHealthCheck.Evaluate();
        HealthScoreText.Text = report.Score.ToString();
        HealthSummaryText.Text = $"{report.Grade} · {report.Items.Count(x => x.Ok)}/{report.Items.Count} 项通过";
        var color = report.Score >= 90
            ? Windows.UI.Color.FromArgb(255, 46, 196, 142)
            : report.Score >= 70
                ? Windows.UI.Color.FromArgb(255, 235, 160, 50)
                : Windows.UI.Color.FromArgb(255, 220, 70, 70);
        HealthScoreText.Foreground = new SolidColorBrush(color);
    }

    private async void HealthCheck_Click(object sender, RoutedEventArgs e)
    {
        var report = SystemHealthCheck.Evaluate();
        RefreshHealthCard();
        var text = new TextBlock
        {
            Text = report.ToText(),
            TextWrapping = TextWrapping.Wrap,
            FontFamily = new FontFamily("Microsoft YaHei UI"),
            FontSize = 12.5,
            LineHeight = 22
        };
        var scroll = new ScrollViewer { Content = text, MaxHeight = 420, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var dialog = new ContentDialog
        {
            Title = $"系统安全体检 · {report.Score} 分",
            Content = scroll,
            CloseButtonText = "知道了",
            XamlRoot = XamlRoot
        };
        try { await dialog.ShowAsync(); } catch { }
    }

    private void SmartScan_Click(object sender, RoutedEventArgs e) => _ = App.MainWindow.NavigateToScanMode(0);

    private void FullScan_Click(object sender, RoutedEventArgs e) => _ = App.MainWindow.NavigateToScanMode(1);

    private void CustomScan_Click(object sender, RoutedEventArgs e) => _ = App.MainWindow.NavigateToScanMode(3);

    private void OpenSettings_Click(object sender, RoutedEventArgs e) => App.MainWindow.NavigateTo("settings");

    private void OpenHistory_Click(object sender, RoutedEventArgs e) => App.MainWindow.NavigateTo("history");
}