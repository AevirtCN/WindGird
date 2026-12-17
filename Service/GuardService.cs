namespace WindGird.Service;

/// <summary>
/// 守护服务本体。
///
/// 关键设计：注册状态时 **不上报 SERVICE_ACCEPT_STOP**，所以 SCM 侧的 sc stop / net stop /
/// 服务管理器里的"停止"会立刻收到 ERROR_SERVICE_CANNOT_ACCEPT_CTRL(1052)，
/// 从调用方看就是"这个服务坏了、关不掉"。唯一能停它的路径是带管理员权限生成的 HMAC 票据。
///
/// 边界：拦截 services.exe 的 SCM RPC 需要内核驱动，属系统级篡改，这里不假装能做。
/// </summary>
internal sealed class GuardService
{
    public const string ServiceName = "WindGirdGuard";
    public const string DisplayName = "WindGird Guard";

    private readonly Native.HandlerExFunction _handler;
    private IntPtr _statusHandle;
    private volatile bool _stopRequested;
    private byte[] _key = [];

    public GuardService() => _handler = HandleControl;

    public void RunFromServiceMain()
    {
        _statusHandle = Native.RegisterServiceCtrlHandlerExW(ServiceName, _handler, IntPtr.Zero);
        if (_statusHandle == IntPtr.Zero)
        {
            return;
        }

        ReportStatus(Native.ServiceStartPending, 0, 5000);

        _key = ControlChannel.EnsureKey();
        ControlChannel.Log("service starting, control key ready");

        ReportStatus(Native.ServiceRunning, 0, 0);

        var lastBeat = DateTime.UtcNow;

        while (!_stopRequested)
        {
            try
            {
                if (File.Exists(ControlChannel.TicketPath))
                {
                    var content = File.ReadAllText(ControlChannel.TicketPath).Trim();
                    File.Delete(ControlChannel.TicketPath);

                    if (ControlChannel.VerifyTicket(content, _key))
                    {
                        ControlChannel.Log("authorized stop ticket accepted");
                        _stopRequested = true;
                        break;
                    }

                    ControlChannel.Log("invalid stop ticket rejected");
                }

                if ((DateTime.UtcNow - lastBeat).TotalMinutes >= 5)
                {
                    ControlChannel.Log("heartbeat");
                    lastBeat = DateTime.UtcNow;
                }
            }
            catch (Exception ex)
            {
                ControlChannel.Log("loop error: " + ex.Message);
            }

            Thread.Sleep(2000);
        }

        ReportStatus(Native.ServiceStopPending, 0, 5000);
        ControlChannel.Log("service stopped");
        ReportStatus(Native.ServiceStopped, 0, 0);
    }

    /// <summary>控制台调试模式：不经过 SCM，Ctrl+C 结束。</summary>
    public void RunConsole()
    {
        _key = ControlChannel.EnsureKey();
        Console.WriteLine("WindGird Guard 控制台模式，Ctrl+C 退出。");
        Console.WriteLine($"控制目录：{ControlChannel.ControlDir}");

        using var stop = new ManualResetEventSlim(false);
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stop.Set();
        };

        while (!stop.IsSet)
        {
            if (File.Exists(ControlChannel.TicketPath))
            {
                var content = File.ReadAllText(ControlChannel.TicketPath).Trim();
                File.Delete(ControlChannel.TicketPath);

                if (ControlChannel.VerifyTicket(content, _key))
                {
                    Console.WriteLine("收到合法票据，退出。");
                    break;
                }

                Console.WriteLine("票据无效，忽略。");
            }

            stop.Wait(1500);
        }
    }

    private int HandleControl(int control, int eventType, IntPtr eventData, IntPtr context)
    {
        switch (control)
        {
            case Native.ServiceControlStop:
                ControlChannel.Log("stop control rejected: not accepted");
                return Native.ErrorServiceCannotAcceptCtrl;

            case Native.ServiceControlShutdown:
                ControlChannel.Log("system shutdown, allowing exit");
                _stopRequested = true;
                return 0;

            case Native.ServiceControlInterrogate:
                ReportStatus(Native.ServiceRunning, 0, 0);
                return 0;

            default:
                return 0;
        }
    }

    private void ReportStatus(int state, int acceptedControls, int waitHint)
    {
        if (_statusHandle == IntPtr.Zero)
        {
            return;
        }

        var status = new Native.ServiceStatus
        {
            dwServiceType = Native.ServiceWin32OwnProcess,
            dwCurrentState = state,
            dwControlsAccepted = acceptedControls,
            dwWin32ExitCode = 0,
            dwServiceSpecificExitCode = 0,
            dwCheckPoint = 0,
            dwWaitHint = waitHint
        };

        Native.SetServiceStatus(_statusHandle, ref status);
    }
}