using WindGird.UI.Views;

namespace WindGird.UI.Services.Wpf;

/// <summary>顶部流体云的服务入口，保证只在 UI 线程创建/更新窗口。</summary>
public static class FluidCloudService
{
    private static FluidCloudWindow? _window;

    public static void Update(string eventName, string content, string kind = "info", bool sticky = false, double holdSeconds = 4.2)
    {
        var kindEnum = kind?.ToLowerInvariant() switch
        {
            "danger" or "malicious" or "error" => NotificationKind.Danger,
            "warning" or "warn" => NotificationKind.Warning,
            "clean" or "success" => NotificationKind.Clean,
            _ => NotificationKind.Info,
        };

        var dispatcher = App.MainWindow?.DispatcherQueue;
        if (dispatcher is null) return;
        void Apply()
        {
            try
            {
                _window ??= new FluidCloudWindow();
                _window.Update(eventName ?? "", content ?? "", kindEnum, sticky, holdSeconds);
            }
            catch
            {
                // 流体云失败不影响主流程
            }
        }

        if (dispatcher.HasThreadAccess) Apply();
        else dispatcher.TryEnqueue(Apply);
    }

    /// <summary>兼容旧调用：现在流体云完全独立，不需要通知外部组件。</summary>
    public static void NotifyHidden()
    {
    }
}
