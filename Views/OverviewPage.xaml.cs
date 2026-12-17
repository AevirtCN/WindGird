using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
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
    }

    private void SmartScan_Click(object sender, RoutedEventArgs e) => _ = App.MainWindow.NavigateToScanMode(0);

    private void FullScan_Click(object sender, RoutedEventArgs e) => _ = App.MainWindow.NavigateToScanMode(1);

    private void CustomScan_Click(object sender, RoutedEventArgs e) => _ = App.MainWindow.NavigateToScanMode(3);

    private void OpenSettings_Click(object sender, RoutedEventArgs e) => App.MainWindow.NavigateTo("settings");

    private void OpenHistory_Click(object sender, RoutedEventArgs e) => App.MainWindow.NavigateTo("history");
}