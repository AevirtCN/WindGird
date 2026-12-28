using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace WindGird.UI.Services.Driver;

/// <summary>对应 Driver/WindGirdKernelIoctl.h 的事件结构（540 字节，Pack=4）。</summary>
public readonly struct KernelEvent
{
    public const int EventSize = 540;

    public uint Size { get; init; }
    public uint Type { get; init; }
    public uint ProcessId { get; init; }
    public uint ParentProcessId { get; init; }
    /// <summary>对于 DeleteQuery：等待用户确认的请求 ID；ParentProcessId 为最近 1 秒删除计数。</summary>
    public uint Reserved { get; init; }
    public string ImagePath { get; init; }

    public const uint ProcessCreate = 1;
    public const uint ProcessExit = 2;
    public const uint ImageLoad = 3;
    public const uint DeleteQuery = 4;

    internal static KernelEvent Parse(byte[] buffer, int offset)
    {
        var path = Encoding.Unicode.GetString(buffer, offset + 20, 520);
        var nul = path.IndexOf('\0');
        if (nul >= 0)
        {
            path = path[..nul];
        }

        return new KernelEvent
        {
            Size = BitConverter.ToUInt32(buffer, offset),
            Type = BitConverter.ToUInt32(buffer, offset + 4),
            ProcessId = BitConverter.ToUInt32(buffer, offset + 8),
            ParentProcessId = BitConverter.ToUInt32(buffer, offset + 12),
            Reserved = BitConverter.ToUInt32(buffer, offset + 16),
            ImagePath = path
        };
    }
}

/// <summary>对应 Driver/WindGirdKernelIoctl.h 的 WG_GUARD_CONFIG（2116 字节，Pack=4）。</summary>
[StructLayout(LayoutKind.Sequential, Pack = 4, CharSet = CharSet.Unicode)]
public struct KernelFileGuardConfig
{
    public uint Size;
    public uint Enabled;
    public uint BurstThreshold;
    public uint WindowMs;
    public uint WaitTimeoutMs;
    public uint AllowTtlMs;
    public uint DenyTtlMs;
    public uint AllowedPid;
    public uint RootCount;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Root0;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Root1;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Root2;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Root3;
}

[StructLayout(LayoutKind.Sequential, Pack = 4)]
internal struct KernelDeleteDecision
{
    public uint Size;
    public uint RequestId;
    public uint Allow;
}

public sealed record KernelDeleteRequest(uint RequestId, uint ProcessId, int RecentCount, string NtPath);

/// <summary>
/// WindGirdKernel.sys 的用户态客户端。仅有在“WindGird For Development”版且系统已重启进入
/// 测试签名模式、内核驱动已加载时才能打开设备；普通安装（用户态实时防护）下 TryStart 返回 null，
/// 调用方按“无驱动”路径继续工作即可。
/// </summary>
public sealed class KernelMonitor : IDisposable
{
    private const string DevicePath = @"\\.\WindGirdKernel";
    private const uint FileDeviceUnknown = 0x00000022;
    private const uint MethodBuffered = 0;
    private const uint FileReadData = 0x0001;
    private const uint FileWriteData = 0x0002;

    private static uint CtlCode(uint function, uint access) =>
        (FileDeviceUnknown << 16) | (access << 14) | (function << 2) | MethodBuffered;

    private static readonly uint IoctlGetEvents = CtlCode(0x801, FileReadData);
    private static readonly uint IoctlClearEvents = CtlCode(0x802, FileWriteData);
    private static readonly uint IoctlSetGuardConfig = CtlCode(0x804, FileWriteData);
    private static readonly uint IoctlResolveDelete = CtlCode(0x805, FileWriteData);

    private const int BatchEvents = 64;

    private readonly SafeFileHandle _handle;
    private readonly CancellationTokenSource _cts = new();
    private readonly Thread _thread;
    private readonly Action<KernelEvent> _onEvent;
    private long _pulled;
    private volatile bool _guardActive;

    public bool IsRunning { get; private set; }

    public long PulledEvents => Interlocked.Read(ref _pulled);

    private KernelMonitor(SafeFileHandle handle, Action<KernelEvent> onEvent)
    {
        _handle = handle;
        _onEvent = onEvent;
        _thread = new Thread(Loop)
        {
            IsBackground = true,
            Name = "WindGird.KernelMonitor"
        };
    }

    /// <summary>尝试打开 \\.\WindGirdKernel 并启动拉取线程；驱动不存在/未加载时返回 null。</summary>
    public static KernelMonitor? TryStart(Action<KernelEvent> onEvent)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            var handle = CreateFile(
                DevicePath,
                FileAccess.ReadWrite,
                FileShare.ReadWrite,
                IntPtr.Zero,
                FileMode.Open,
                FileAttributes.Normal,
                IntPtr.Zero);
            if (handle.IsInvalid)
            {
                handle.Dispose();
                return null;
            }

            var monitor = new KernelMonitor(handle, onEvent);
            monitor.IsRunning = true;
            monitor._thread.Start();
            return monitor;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>下发内核删除拦截策略（受保护目录、阈值、等待超时与允许的 PID）。</summary>
    public bool ConfigureFileGuard(KernelFileGuardConfig config)
    {
        try
        {
            config.Root0 ??= string.Empty;
            config.Root1 ??= string.Empty;
            config.Root2 ??= string.Empty;
            config.Root3 ??= string.Empty;
            var size = Marshal.SizeOf<KernelFileGuardConfig>();
            config.Size = (uint)size;
            var ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(config, ptr, false);
                var ok = DeviceIoControl(_handle, IoctlSetGuardConfig, ptr, size, IntPtr.Zero, 0, out _, IntPtr.Zero);
                _guardActive = ok && config.Enabled != 0;
                return ok;
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        catch
        {
            return false;
        }
    }

    /// <summary>回复内核：允许或阻止某个等待中的删除请求。</summary>
    public bool ResolveDeleteRequest(uint requestId, bool allow)
    {
        try
        {
            var decision = new KernelDeleteDecision
            {
                Size = (uint)Marshal.SizeOf<KernelDeleteDecision>(),
                RequestId = requestId,
                Allow = allow ? 1u : 0u
            };
            var size = Marshal.SizeOf<KernelDeleteDecision>();
            var ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(decision, ptr, false);
                return DeviceIoControl(_handle, IoctlResolveDelete, ptr, size, IntPtr.Zero, 0, out _, IntPtr.Zero);
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        catch
        {
            return false;
        }
    }

    private void Loop()
    {
        var input = BitConverter.GetBytes((uint)BatchEvents);
        var output = new byte[KernelEvent.EventSize * BatchEvents];

        while (!_cts.IsCancellationRequested)
        {
            try
            {
                var ok = DeviceIoControl(
                    _handle,
                    IoctlGetEvents,
                    input,
                    input.Length,
                    output,
                    output.Length,
                    out var bytesReturned,
                    IntPtr.Zero);

                if (ok && bytesReturned >= KernelEvent.EventSize)
                {
                    var count = (int)(bytesReturned / KernelEvent.EventSize);
                    Interlocked.Add(ref _pulled, count);
                    for (var i = 0; i < count; i++)
                    {
                        try
                        {
                            _onEvent(KernelEvent.Parse(output, i * KernelEvent.EventSize));
                        }
                        catch
                        {
                            // 单个事件处理失败不影响后续
                        }
                    }

                    if (count == BatchEvents)
                    {
                        // 还有积压，立刻继续拉
                        continue;
                    }
                }
            }
            catch
            {
                // 驱动被卸载/停止时设备句柄失效：安静退出
            }

            // 启用内核删除拦截时轮询更密，保证删除弹窗能在一帧左右内出现；
            // 仅观测模式（无拦截）仍用 350ms，降低空闲 CPU 占用。
            _cts.Token.WaitHandle.WaitOne(_guardActive ? 50 : 350);
        }
    }

    public void Dispose()
    {
        try
        {
            IsRunning = false;
            _cts.Cancel();
        }
        catch
        {
            // 忽略
        }

        try
        {
            _handle.Dispose();
        }
        catch
        {
            // 忽略
        }

        try
        {
            _thread.Join(500);
        }
        catch
        {
            // 忽略
        }

        _cts.Dispose();
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string lpFileName,
        FileAccess dwDesiredAccess,
        FileShare dwShareMode,
        IntPtr lpSecurityAttributes,
        FileMode dwCreationDisposition,
        FileAttributes dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        byte[]? lpInBuffer,
        int nInBufferSize,
        byte[] lpOutBuffer,
        int nOutBufferSize,
        out int lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        IntPtr lpInBuffer,
        int nInBufferSize,
        IntPtr lpOutBuffer,
        int nOutBufferSize,
        out int lpBytesReturned,
        IntPtr lpOverlapped);
}

/// <summary>把内核返回的 NT 设备路径（\Device\HarddiskVolumeX\...）转成 Win32 路径。</summary>
public static class NtPathMapper
{
    private static readonly Lazy<List<(string Device, string Drive)>> DriveMap = new(BuildMap);

    public static string ToWin32Path(string ntPath)
    {
        if (string.IsNullOrEmpty(ntPath))
        {
            return string.Empty;
        }

        if (ntPath.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return Path.Combine(win, ntPath[@"\SystemRoot\".Length..]);
        }

        if (ntPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return ntPath[4..];
        }

        foreach (var (device, drive) in DriveMap.Value)
        {
            if (ntPath.StartsWith(device, StringComparison.OrdinalIgnoreCase))
            {
                return drive + ntPath[device.Length..];
            }
        }

        return ntPath;
    }

    /// <summary>把 Win32 路径转换成内核看到的 NT 设备路径前缀（\Device\HarddiskVolumeX\...）。</summary>
    public static string ToNtPathPrefix(string win32Path)
    {
        if (string.IsNullOrWhiteSpace(win32Path))
        {
            return string.Empty;
        }

        try
        {
            var full = Path.GetFullPath(win32Path).TrimEnd('\\');
            if (full.Length >= 2 && full[1] == ':')
            {
                var drive = full[..2];
                foreach (var (device, mapped) in DriveMap.Value)
                {
                    if (string.Equals(mapped, drive, StringComparison.OrdinalIgnoreCase))
                    {
                        return device + full[2..];
                    }
                }
            }
            return full;
        }
        catch
        {
            return win32Path;
        }
    }

    private static List<(string Device, string Drive)> BuildMap()
    {
        var list = new List<(string, string)>();
        try
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                var letter = drive.Name.TrimEnd('\\');
                if (letter.Length != 2 || letter[1] != ':')
                {
                    continue;
                }

                var sb = new StringBuilder(1024);
                if (QueryDosDevice(letter, sb, sb.Capacity) > 0)
                {
                    foreach (var target in sb.ToString().Split('\0', StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (target.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                        {
                            list.Add((target, letter));
                        }
                    }
                }
            }
        }
        catch
        {
            // 映射失败就退回原始路径
        }

        return list;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);
}