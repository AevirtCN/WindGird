using Microsoft.UI.Dispatching;
using WindGird.Setup.Services;

namespace WindGird.Setup;

/// <summary>
/// 入口。带 --silent / --verify 时完全不起界面，直接跑安装或自检并返回退出码，
/// 方便脚本化部署和无人值守验证；不带参数就是正常的安装向导。
/// </summary>
public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        SetupLog.Info("================ WindGirdSetup 启动 ================");
        SetupLog.Info($"参数: {string.Join(" ", args)}");
        SetupLog.Info($"进程: {Environment.ProcessPath}");
        SetupLog.Info($"工作目录: {Environment.CurrentDirectory}");
        SetupLog.Info($"基目录: {AppContext.BaseDirectory}");
        SetupLog.Info($"管理员: {SetupEngine.IsElevated}");

        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            SetupLog.Error("AppDomain.UnhandledException", e.ExceptionObject as Exception);
        };

        try
        {
            // 单文件引导器会把 app/ cert/ 先解到本地，再用这个参数把位置告诉安装器
            for (var i = 0; i < args.Length - 1; i++)
            {
                if (args[i].Equals("--payload-dir", StringComparison.OrdinalIgnoreCase))
                {
                    Payload.ExternalStage = args[i + 1];
                    SetupLog.Info($"外部安装文件: {Payload.ExternalStage}");
                }
            }

            SetupLog.Info($"外部安装文件可用: {Payload.HasExternalStage}");

            // 注意：Boot 传进来的参数顺序是 --payload-dir ... [--silent]，不能只看 args[0]。
            var cliMode = args.Any(a => a.Equals("--silent", StringComparison.OrdinalIgnoreCase))
                          || args.Any(a => a.Equals("--verify", StringComparison.OrdinalIgnoreCase))
                          || args.Any(a => a.Equals("--restore-config", StringComparison.OrdinalIgnoreCase))
                          || args.Any(a => a.Equals("--backup-config", StringComparison.OrdinalIgnoreCase))
                          || args.Any(a => a.Equals("--help", StringComparison.OrdinalIgnoreCase))
                          || args.Any(a => a.Equals("-h", StringComparison.OrdinalIgnoreCase));
            if (cliMode)
            {
                return Cli.Run(args);
            }

            WinRT.ComWrappersSupport.InitializeComWrappers();
            Microsoft.UI.Xaml.Application.Start(callbackParams =>
            {
                try
                {
                    var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
                    SynchronizationContext.SetSynchronizationContext(context);
                    _ = new App();
                }
                catch (Exception ex)
                {
                    SetupLog.Error("Application.Start 回调异常", ex);
                    throw;
                }
            });

            SetupLog.Info("Application.Start 正常返回");
            return 0;
        }
        catch (Exception ex)
        {
            SetupLog.Error("Program.Main 未处理异常", ex);
            return 1;
        }
    }
}
