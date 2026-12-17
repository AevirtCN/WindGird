namespace WindGird.UI.Services.Wpf;

/// <summary>业务层统一提示入口：右下角 WPF 液态玻璃弹窗。</summary>
public static class ToastCenter
{
    public static void Info(string title, string body, string kind = "info", string? actionText = null, Action? action = null)
        => WpfBridge.Toast(title, body, kind, actionText, action);

    public static void Malicious(string title, string body, string? actionText = null, Action? action = null)
        => WpfBridge.Toast(title, body, "danger", actionText, action);

    public static void Clean(string title, string body)
        => WpfBridge.Toast(title, body, "clean");

    public static void Warning(string title, string body)
        => WpfBridge.Toast(title, body, "warning");

    public static void SyncFromSettings()
    {
        // 设置修改后弹窗样式不需要重建；这里保留刷新入口供设置页调用
    }
}