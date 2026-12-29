using WindGird.UI.Services.Integrations;
using WindGird.UI.Views;

namespace WindGird.UI.Services.Wpf;

/// <summary>顶部流体云的服务入口，保证只在 UI 线程创建/更新窗口。</summary>
public static class FluidCloudService
{
    private static FluidCloudWindow? _window;

    public static void Update(string eventName, string content, string kind = "info", bool sticky = false, double holdSeconds = 4.2)
    {
        // V1.4.0：ClassIsland 联动。
        // · use_ci：事件写入本地文件桥，由 ClassIsland 插件用提醒展示，WindGird 不再弹自己的流体云；
        // · hide_ci：WindGird 正常显示流体云，插件同时临时隐藏 ClassIsland 主窗口，收起后恢复。
        var mode = ClassIslandBridge.ModeOff;
        try
        {
            mode = ClassIslandBridge.EffectiveMode;
            if (mode == ClassIslandBridge.ModeUseCi)
            {
                ClassIslandBridge.PublishFluidActive(eventName ?? "", content ?? "", kind ?? "info", sticky);
                var dispatcher = App.MainWindow?.DispatcherQueue;
                if (dispatcher is not null)
                {
                    void HideLocal()
                    {
                        try { _window?.HideForCiTakeover(); } catch { }
                    }
                    if (dispatcher.HasThreadAccess) HideLocal();
                    else dispatcher.TryEnqueue(HideLocal);
                }
                return;
            }
            if (mode == ClassIslandBridge.ModeHideCi)
            {
                ClassIslandBridge.PublishFluidActive(eventName ?? "", content ?? "", kind ?? "info", sticky);
            }
            else if (mode == ClassIslandBridge.ModeOff)
            {
                ClassIslandBridge.PublishFluidHidden();
            }
        }
        catch
        {
            // ClassIsland 文件桥异常绝不能影响原生流体云
        }

        var kindEnum = kind?.ToLowerInvariant() switch
        {
            "danger" or "malicious" or "error" => NotificationKind.Danger,
            "warning" or "warn" => NotificationKind.Warning,
            "clean" or "success" => NotificationKind.Clean,
            _ => NotificationKind.Info,
        };

        var dispatcher2 = App.MainWindow?.DispatcherQueue;
        if (dispatcher2 is null) return;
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

        if (dispatcher2.HasThreadAccess) Apply();
        else dispatcher2.TryEnqueue(Apply);
    }

    /// <summary>流体云收起动画结束时回调：通知 ClassIsland 插件恢复被临时隐藏的主窗口。</summary>
    public static void NotifyHidden()
    {
        try { ClassIslandBridge.PublishFluidHidden(); } catch { }
    }
}
