using System.Diagnostics;
using System.Text;

namespace WindGird.UI.Services.Wpf;

/// <summary>
/// 主程序访问 WPF 渲染宿主（WindGird.Wpf.exe，.NET Framework 4.8 系统 WPF）的桥：
/// 全局液态玻璃 OOBE、右下角拦截/扫描弹窗、关键帧交接信号。
/// </summary>
public static class WpfBridge
{
    private static EventWaitHandle? _handoff;
    private static readonly object ToastGate = new();
    private static readonly List<DateTime> ToastTimes = new();
    private static readonly List<Views.ToastWindow> ActiveToasts = new();

    public static string HostExePath => Path.Combine(AppContext.BaseDirectory, "WpfHost", "WindGird.Wpf.exe");

    public static void Initialize()
    {
        // 宿主进程按需拉起，这里不需要常驻线程
    }

    public static async Task<bool> ShowOobeAsync()
    {
        var host = HostExePath;
        if (!File.Exists(host))
        {
            throw new FileNotFoundException("WPF 渲染宿主缺失", host);
        }

        var resultFile = Path.Combine(Path.GetTempPath(), $"wg-oobe-{Guid.NewGuid():N}.txt");
        var eventName = $"Local\\WindGirdOobe-{Environment.ProcessId}-{Guid.NewGuid():N}";
        _handoff?.Dispose();
        _handoff = new EventWaitHandle(false, EventResetMode.ManualReset, eventName);

        var psi = new ProcessStartInfo(host)
        {
            UseShellExecute = false,
            Arguments = $"--oobe --result \"{resultFile}\" --handoff {eventName}"
        };
        using var process = Process.Start(psi) ?? throw new InvalidOperationException("无法启动 WPF 渲染宿主");

        var deadline = DateTime.UtcNow.AddMinutes(20);
        while (DateTime.UtcNow < deadline)
        {
            await Task.Delay(120).ConfigureAwait(false);
            if (File.Exists(resultFile))
            {
                string text;
                try { text = File.ReadAllText(resultFile).Trim(); }
                catch { text = string.Empty; }
                try { File.Delete(resultFile); } catch { }
                return string.Equals(text, "ok", StringComparison.Ordinal);
            }
            if (process.HasExited)
            {
                // 宿主异常退出：交给调用方回退到 WinUI OOBE
                throw new InvalidOperationException($"WPF 渲染宿主已退出（代码 {process.ExitCode}）");
            }
        }
        return false;
    }

    /// <summary>主窗口显示后通知 WPF 宿主淡出并关闭 OOBE 玻璃窗。</summary>
    public static void CompleteOobeTransition()
    {
        try { _handoff?.Set(); } catch { }
    }

    public static void Toast(string title, string body, string kind = "info", string? actionText = null, Action? action = null,
        string? secondaryText = null, Action? secondaryAction = null, double autoDismissSeconds = 6.5,
        Action? closedWithoutChoice = null)
    {
        try
        {
            // V1.2.2：弹窗改用 WinUI 3 合成器窗口，系统 Acrylic 才能真正模糊桌面；
            // WPF 的 AllowsTransparency 分层窗口无法与 DWM Acrylic 叠加，之前因此完全不透明。
            var dispatcher = App.MainWindow?.DispatcherQueue;
            if (dispatcher is null)
            {
                return;
            }

            dispatcher.TryEnqueue(() =>
            {
                try
                {
                    int slot;
                    lock (ToastGate)
                    {
                        var cutoff = DateTime.UtcNow.AddSeconds(-7);
                        ToastTimes.RemoveAll(t => t < cutoff);
                        slot = ToastTimes.Count;
                        ToastTimes.Add(DateTime.UtcNow);
                    }

                    Views.ToastWindow? window = null;
                    window = new Views.ToastWindow(
                        title ?? "", body ?? "", kind ?? "info", actionText, action, slot,
                        w =>
                        {
                            lock (ActiveToasts)
                            {
                                ActiveToasts.Remove(w);
                            }
                        },
                        secondaryText, secondaryAction, autoDismissSeconds, closedWithoutChoice);
                    lock (ActiveToasts)
                    {
                        ActiveToasts.Add(window);
                    }
                    window.ShowToast();
                }
                catch
                {
                    // 弹窗失败不影响主业务
                }
            });
        }
        catch
        {
            // 弹窗失败不影响主业务
        }
    }
}