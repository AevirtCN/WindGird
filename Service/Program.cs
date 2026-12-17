using System.Runtime.InteropServices;

namespace WindGird.Service;

internal static class Program
{
    private static int Main(string[] args)
    {
        var command = args.Length > 0 ? args[0].ToLowerInvariant() : string.Empty;

        return command switch
        {
            "install" => Install(true),
            "install-manual" => Install(false),
            "uninstall" => Uninstall(),
            "ticket" => WriteTicket(),
            "status" => QueryStatus(),
            "run" => RunConsoleMode(),
            _ => RunAsService()
        };
    }

    private static int RunConsoleMode()
    {
        new GuardService().RunConsole();
        return 0;
    }

    // ================= SCM 模式 =================
    private static int RunAsService()
    {
        var service = new GuardService();
        Native.ServiceMainFunction main = (_, _) => service.RunFromServiceMain();

        var namePtr = Marshal.StringToHGlobalUni(GuardService.ServiceName);
        try
        {
            var table = new[]
            {
                new Native.ServiceTableEntry { lpServiceName = namePtr, lpServiceProc = main },
                new Native.ServiceTableEntry { lpServiceName = IntPtr.Zero, lpServiceProc = null! }
            };

            if (!Native.StartServiceCtrlDispatcherW(table))
            {
                var error = Marshal.GetLastWin32Error();
                Console.Error.WriteLine($"StartServiceCtrlDispatcher 失败（{error}）。手动运行请用 run 子命令。");
                return error;
            }

            GC.KeepAlive(main);
            return 0;
        }
        finally
        {
            Marshal.FreeHGlobal(namePtr);
        }
    }

    // ================= 安装 / 卸载 =================
    private static int Install(bool startAutomatically)
    {
        var exePath = Environment.ProcessPath ?? throw new InvalidOperationException("无法确定自身路径");

        var scm = Native.OpenSCManagerW(null, null, Native.ScManagerAllAccess);
        if (scm == IntPtr.Zero)
        {
            Console.Error.WriteLine($"打开 SCM 失败（{Marshal.GetLastWin32Error()}），请用管理员身份运行。");
            return 1;
        }

        try
        {
            var service = Native.CreateServiceW(
                scm,
                GuardService.ServiceName,
                GuardService.DisplayName,
                Native.ServiceAllAccess,
                Native.ServiceWin32OwnProcess,
                startAutomatically ? Native.StartTypeAuto : 3,
                Native.ErrorControlNormal,
                $"\"{exePath}\"",
                null,
                IntPtr.Zero,
                null,
                null,
                null);

            if (service == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                if (error == Native.ErrorServiceExists)
                {
                    Console.WriteLine("服务已存在，跳过创建。");
                    return 0;
                }

                Console.Error.WriteLine($"创建服务失败（{error}），请用管理员身份运行。");
                return error;
            }

            try
            {
                var description = new Native.DescriptionInfo
                {
                    lpDescription = "WindGird 的本地守护进程：以 LocalSystem 身份常驻，拒绝一切非授权的停止请求。"
                };
                Native.ChangeServiceConfig2W(service, 1, ref description);

                if (!Native.StartServiceW(service, 0, null))
                {
                    var error = Marshal.GetLastWin32Error();
                    Console.WriteLine(error == 1056 ? "服务已在运行。" : $"服务已安装，但启动失败（{error}）。");
                }
            }
            finally
            {
                Native.CloseServiceHandle(service);
            }

            Console.WriteLine($"安装完成：WindGirdGuard（LocalSystem，启动类型={(startAutomatically ? "自动" : "手动")}）。");
            Console.WriteLine("该服务不接受 STOP 控制，sc stop 会返回 1052，这是设计行为。");
            return 0;
        }
        finally
        {
            Native.CloseServiceHandle(scm);
        }
    }

    private static int Uninstall()
    {
        var scm = Native.OpenSCManagerW(null, null, Native.ScManagerAllAccess);
        if (scm == IntPtr.Zero)
        {
            Console.Error.WriteLine("打开 SCM 失败，请用管理员身份运行。");
            return 1;
        }

        try
        {
            var service = Native.OpenServiceW(scm, GuardService.ServiceName,
                Native.Delete | Native.ServiceStop | Native.ServiceQueryStatus);
            if (service == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                Console.Error.WriteLine(error == Native.ErrorServiceDoesNotExist ? "服务不存在。" : $"打开服务失败（{error}）。");
                return error;
            }

            try
            {
                try
                {
                    var key = ControlChannel.EnsureKey();
                    File.WriteAllText(ControlChannel.TicketPath, ControlChannel.CreateTicket(key, TimeSpan.FromSeconds(60)));
                    Thread.Sleep(3000);
                }
                catch
                {
                    // 写不了票据就直接删，SCM 会强制结束进程
                }

                var status = default(Native.ServiceStatus);
                Native.ControlService(service, Native.ServiceControlStop, ref status);
                Thread.Sleep(500);

                if (!Native.DeleteService(service))
                {
                    var error = Marshal.GetLastWin32Error();
                    Console.Error.WriteLine($"删除服务失败（{error}）。");
                    return error;
                }

                Console.WriteLine("服务已卸载。");
                return 0;
            }
            finally
            {
                Native.CloseServiceHandle(service);
            }
        }
        finally
        {
            Native.CloseServiceHandle(scm);
        }
    }

    private static int WriteTicket()
    {
        try
        {
            var key = ControlChannel.EnsureKey();
            File.WriteAllText(ControlChannel.TicketPath, ControlChannel.CreateTicket(key, TimeSpan.FromSeconds(60)));
            Console.WriteLine($"已写入 60 秒有效的停止票据：{ControlChannel.TicketPath}");
            Console.WriteLine("守护服务会在约 2 秒内读取并退出。");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"写入票据失败：{ex.Message}（需要管理员权限读取密钥）");
            return 1;
        }
    }

    private static int QueryStatus()
    {
        var scm = Native.OpenSCManagerW(null, null, Native.ServiceQueryStatus);
        if (scm == IntPtr.Zero)
        {
            Console.Error.WriteLine("打开 SCM 失败。");
            return 1;
        }

        try
        {
            var service = Native.OpenServiceW(scm, GuardService.ServiceName, Native.ServiceQueryStatus);
            if (service == IntPtr.Zero)
            {
                Console.WriteLine("服务未安装。");
                return 0;
            }

            try
            {
                var status = default(Native.ServiceStatus);
                if (Native.QueryServiceStatus(service, ref status))
                {
                    var states = new[] { "?", "STOPPED", "START_PENDING", "STOP_PENDING", "RUNNING" };
                    var state = status.dwCurrentState is >= 1 and <= 4 ? states[status.dwCurrentState] : "?";
                    Console.WriteLine($"WindGirdGuard 状态：{state}，接受控制位：0x{status.dwControlsAccepted:X}");
                }

                return 0;
            }
            finally
            {
                Native.CloseServiceHandle(service);
            }
        }
        finally
        {
            Native.CloseServiceHandle(scm);
        }
    }
}