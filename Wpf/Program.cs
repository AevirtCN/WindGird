using System.Diagnostics;
using System.Reflection;
using System.Text;
using System.Windows;
using System.Windows.Threading;

namespace WindGird.Wpf;

/// <summary>
/// V1.1 WPF 玻璃宿主（.NET Framework 4.8 系统自带 WPF）：
///   WindGird.Wpf.exe --oobe --result &lt;file&gt; --handoff &lt;event&gt;
///   WindGird.Wpf.exe --toast-file &lt;file&gt; --slot &lt;n&gt;
/// 由主程序按需拉起，独立渲染液态玻璃 OOBE 与右下角弹窗，不把 WPF 运行时打进载荷。
/// </summary>
public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        try
        {
            if (args.Contains("--oobe")) return RunOobe(args);
            if (args.Contains("--toast-file")) return RunToast(args);
            return 2;
        }
        catch (Exception ex)
        {
            try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "windgird-wpf-error.log"), ex.ToString()); } catch { }
            return 3;
        }
    }

    private static string? Arg(string[] args, string name)
    {
        for (var i = 0; i < args.Length - 1; i++)
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
        return null;
    }

    private static Application CreateApp()
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
        try
        {
            app.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri("pack://application:,,,/WindGird.Wpf;component/Themes/Glass.xaml", UriKind.Absolute)
            });
        }
        catch (Exception ex)
        {
            try { WindGird.UI.Services.AuditLog.Write("wpf", "theme-load-failed", false, ex.ToString()); } catch { }
        }
        return app;
    }

    private static int RunOobe(string[] args)
    {
        var resultFile = Arg(args, "--result") ?? Path.Combine(Path.GetTempPath(), "windgird-oobe-result.txt");
        var handoffName = Arg(args, "--handoff");
        EventWaitHandle? handoff = null;
        if (!string.IsNullOrWhiteSpace(handoffName))
        {
            try { handoff = new EventWaitHandle(false, EventResetMode.ManualReset, handoffName); } catch { }
        }

        var app = CreateApp();
        var window = new OobeWindow();
        window.Finished += ok =>
        {
            try { File.WriteAllText(resultFile, ok ? "ok" : "cancel", Encoding.UTF8); } catch { }
            if (ok)
            {
                // 等主界面显示后收到交接信号，再让玻璃窗淡出；超时兜底自动关闭。
                Task.Run(() =>
                {
                    if (handoff != null) handoff.WaitOne(TimeSpan.FromSeconds(12));
                    else Thread.Sleep(900);
                    try { window.Dispatcher.BeginInvoke(new Action(window.CompleteHandoff)); } catch { }
                });
            }
            else
            {
                try { window.Dispatcher.BeginInvoke(new Action(() => { window.Close(); app.Shutdown(); })); } catch { }
            }
        };

        app.Run(window);
        handoff?.Dispose();
        Environment.Exit(0);
        return 0;
    }

    private static int RunToast(string[] args)
    {
        var file = Arg(args, "--toast-file")!;
        var slot = int.TryParse(Arg(args, "--slot"), out var s) ? s : 0;
        var lines = File.ReadAllLines(file, Encoding.UTF8);
        string Decode(int i) => i < lines.Length ? Encoding.UTF8.GetString(Convert.FromBase64String(lines[i])) : "";
        var title = Decode(0);
        var body = Decode(1);
        var kind = Decode(2);
        var actionText = Decode(3);
        var actionKey = Decode(4);

        var app = CreateApp();
        Action? action = string.IsNullOrWhiteSpace(actionText) ? null : () => LaunchAction(actionKey);
        var window = new GlassToastWindow(title, body, kind, actionText, action);
        window.Loaded += (_, _) =>
        {
            window.Reposition(slot);
            app.ShutdownMode = ShutdownMode.OnMainWindowClose;
            app.MainWindow = window;
        };
        app.Run(window);
        try { File.Delete(file); } catch { }
        Environment.Exit(0);
        return 0;
    }

    private static void LaunchAction(string actionKey)
    {
        try
        {
            var exe = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "WindGird.exe"));
            if (!File.Exists(exe)) return;
            var psi = new ProcessStartInfo(exe)
            {
                UseShellExecute = false,
                Arguments = string.Equals(actionKey, "quarantine", StringComparison.OrdinalIgnoreCase)
                    ? "--navigate quarantine"
                    : ""
            };
            Process.Start(psi);
        }
        catch { }
    }
}