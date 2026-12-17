using System.Runtime.InteropServices;

namespace WindGird.Service;

/// <summary>只依赖 advapi32 的 SCM 互操作，服务本体不引入任何第三方包。</summary>
internal static class Native
{
    public const int ServiceWin32OwnProcess = 0x00000010;
    public const int ServiceAcceptStop = 0x00000001;
    public const int ServiceAcceptShutdown = 0x00000004;

    public const int ServiceStopped = 0x00000001;
    public const int ServiceStartPending = 0x00000002;
    public const int ServiceStopPending = 0x00000003;
    public const int ServiceRunning = 0x00000004;

    public const int ServiceControlStop = 0x00000001;
    public const int ServiceControlInterrogate = 0x00000004;
    public const int ServiceControlShutdown = 0x00000005;

    public const uint ScManagerAllAccess = 0xF003F;
    public const uint ServiceAllAccess = 0xF01FF;
    public const uint ServiceQueryStatus = 0x0004;
    public const uint ServiceStart = 0x0010;
    public const uint ServiceStop = 0x0020;
    public const uint Delete = 0x00010000;

    public const int ErrorServiceExists = 1073;
    public const int ErrorServiceDoesNotExist = 1060;
    public const int ErrorServiceCannotAcceptCtrl = 1052;
    public const int ErrorServiceNotActive = 1062;

    public const int StartTypeAuto = 0x00000002;
    public const int ErrorControlNormal = 0x00000001;

    public delegate void ServiceMainFunction(int argc, IntPtr argv);

    public delegate int HandlerExFunction(int control, int eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceStatus
    {
        public int dwServiceType;
        public int dwCurrentState;
        public int dwControlsAccepted;
        public int dwWin32ExitCode;
        public int dwServiceSpecificExitCode;
        public int dwCheckPoint;
        public int dwWaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceTableEntry
    {
        public IntPtr lpServiceName;
        public ServiceMainFunction lpServiceProc;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool StartServiceCtrlDispatcherW(ServiceTableEntry[] lpServiceStartTable);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern IntPtr RegisterServiceCtrlHandlerExW(string lpServiceName, HandlerExFunction lpHandlerProc, IntPtr lpContext);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool SetServiceStatus(IntPtr hServiceStatus, ref ServiceStatus lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateServiceW(IntPtr hScManager, string serviceName, string displayName,
        uint desiredAccess, int serviceType, int startType, int errorControl, string binaryPath,
        string? loadOrderGroup, IntPtr tagId, string? dependencies, string? serviceStartName,
        string? password);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr OpenServiceW(IntPtr hScManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool DeleteService(IntPtr hService);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool StartServiceW(IntPtr hService, int argc, string[]? argv);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool ControlService(IntPtr hService, int control, ref ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool QueryServiceStatus(IntPtr hService, ref ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool CloseServiceHandle(IntPtr hScObject);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool ChangeServiceConfig2W(IntPtr hService, int infoLevel, ref DescriptionInfo info);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DescriptionInfo
    {
        public string lpDescription;
    }
}