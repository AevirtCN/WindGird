using Microsoft.UI.Xaml;
using WindGird.Setup.Services;

namespace WindGird.Setup;

public partial class App : Application
{
    public static MainWindow Window { get; private set; } = null!;

    public App()
    {
        // 任何漏网的 XAML / async void 异常都先落盘并展示在界面上，绝不能静默闪退
        UnhandledException += OnUnhandledException;
        InitializeComponent();
    }

    private static void OnUnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
        SetupLog.Error("Application.UnhandledException", e.Exception);
        try
        {
            Window?.NotifyUnexpectedError(e.Exception);
            e.Handled = true;
        }
        catch
        {
            // 展示失败时保留原始崩溃，由系统记录
        }
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            Window = new MainWindow();
            Window.Activate();
            SetupLog.Info("主窗口已激活");
        }
        catch (Exception ex)
        {
            SetupLog.Error("OnLaunched 创建主窗口失败", ex);
            throw;
        }
    }
}