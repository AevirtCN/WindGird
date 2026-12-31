using System.Runtime.InteropServices;

namespace WindGird.UI.Services.Tray;

/// <summary>
/// 任务栏通知区（托盘）常驻图标。纯 Win32 Shell_NotifyIcon 实现，不引入 WinForms。
///
/// 自身跑在一条独立 STA 线程上并自建消息循环，所以不会和 WinUI 的消息泵互相干扰；
/// 菜单点击后通过 DispatcherQueue 回到 UI 线程执行回调。
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private const int WmApp = 0x8000;
    private const int TrayCallbackMessage = WmApp + 1;

    private const int WmDestroy = 0x0002;
    private const int WmNull = 0x0000;
    private const int WmRButtonUp = 0x0205;
    private const int WmLButtonDblClk = 0x0203;
    private const int WmLButtonUp = 0x0202;

    private const uint NimAdd = 0;
    private const uint NimModify = 1;
    private const uint NimDelete = 2;

    private const uint NifMessage = 0x01;
    private const uint NifIcon = 0x02;
    private const uint NifTip = 0x04;
    private const uint NifInfo = 0x10;

    private const uint MfString = 0x0000;
    private const uint MfSeparator = 0x0800;
    private const uint TpmReturnCmd = 0x0100;
    private const uint TpmRightButton = 0x0002;

    private const uint ImageIcon = 1;
    private const uint LrLoadFromFile = 0x0010;
    private const uint LrDefaultSize = 0x0040;

    private const int MenuOpen = 1;
    private const int MenuExit = 2;
    private const int MenuPause = 3;
    private const int MenuSandbox = 4;

    private readonly string _tip;
    private readonly string _openText;
    private readonly string _exitText;
    private readonly Action _onOpen;
    private readonly Action _onExit;
    private readonly Func<string>? _pauseText;
    private readonly Action? _onPause;
    private readonly string? _sandboxText;
    private readonly Action? _onSandbox;

    private readonly ManualResetEventSlim _ready = new(false);
    private readonly WndProc _proc;
    private readonly string _className = "WindGirdTray_" + Guid.NewGuid().ToString("N")[..8];

    private Thread? _thread;
    private IntPtr _hwnd;
    private IntPtr _hIcon;
    private bool _disposed;

    public TrayIcon(string tip, string openText, string exitText, Action onOpen, Action onExit,
        Func<string>? pauseText = null, Action? onPause = null,
        string? sandboxText = null, Action? onSandbox = null)
    {
        _tip = tip;
        _openText = openText;
        _exitText = exitText;
        _onOpen = onOpen;
        _onExit = onExit;
        _pauseText = pauseText;
        _onPause = onPause;
        _sandboxText = sandboxText;
        _onSandbox = onSandbox;
        _proc = WindowProc;
    }

    /// <summary>创建托盘图标。成功返回 true；失败（例如资源管理器未就绪）不影响主程序。</summary>
    public bool Show(string? iconPath)
    {
        _thread = new Thread(() => Run(iconPath))
        {
            IsBackground = true,
            Name = "WindGird.Tray"
        };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();

        return _ready.Wait(TimeSpan.FromSeconds(3)) && _hwnd != IntPtr.Zero;
    }

    /// <summary>动态更新悬浮提示（例如显示当前防护状态）。</summary>
    public void SetTooltip(string tip)
    {
        if (_hwnd == IntPtr.Zero)
        {
            return;
        }

        var data = BuildData();
        data.szTip = Truncate(tip, 127);
        data.uFlags = NifTip;
        Shell_NotifyIconW(NimModify, ref data);
    }

    /// <summary>弹一个系统托盘气泡（实时防护命中时用），不抢焦点。</summary>
    public void ShowBalloon(string title, string body, bool warning = true)
    {
        if (_hwnd == IntPtr.Zero)
        {
            return;
        }

        var data = BuildData();
        data.uFlags = NifInfo;
        data.szInfoTitle = Truncate(title, 63);
        data.szInfo = Truncate(body, 255);
        data.dwInfoFlags = warning ? 0x2u : 0x1u; // NIIF_WARNING / NIIF_INFO
        Shell_NotifyIconW(NimModify, ref data);
    }

    private void Run(string? iconPath)
    {
        var hInstance = GetModuleHandleW(null);

        var wc = new WndClassEx
        {
            cbSize = (uint)Marshal.SizeOf<WndClassEx>(),
            lpfnWndProc = _proc,
            hInstance = hInstance,
            lpszClassName = _className
        };

        if (RegisterClassExW(ref wc) == 0)
        {
            Log("RegisterClassEx failed err=" + Marshal.GetLastWin32Error());
            _ready.Set();
            return;
        }

        // HWND_MESSAGE = (HWND)-3：消息专用窗口，不出现在任务栏与 Alt-Tab
        _hwnd = CreateWindowExW(0, _className, "WindGirdTray", 0, 0, 0, 0, 0,
            new IntPtr(-3), IntPtr.Zero, hInstance, IntPtr.Zero);

        if (_hwnd == IntPtr.Zero)
        {
            Log("CreateWindowEx failed err=" + Marshal.GetLastWin32Error());
            UnregisterClassW(_className, hInstance);
            _ready.Set();
            return;
        }

        if (!string.IsNullOrEmpty(iconPath) && File.Exists(iconPath))
        {
            _hIcon = LoadImageW(IntPtr.Zero, iconPath, ImageIcon, 0, 0, LrLoadFromFile | LrDefaultSize);
            if (_hIcon == IntPtr.Zero)
            {
                Log($"LoadImage failed path={iconPath} exists={File.Exists(iconPath)} err={Marshal.GetLastWin32Error()}");
            }
        }

        var data = BuildData();
        data.uFlags = NifMessage | NifIcon | NifTip;
        data.szTip = Truncate(_tip, 127);
        var added = Shell_NotifyIconW(NimAdd, ref data);
        Log($"NIM_ADD ok={added} iconHandle={_hIcon} hwnd={_hwnd}");
        _ready.Set();

        while (GetMessageW(out var msg, IntPtr.Zero, 0, 0) > 0)
        {
            TranslateMessage(ref msg);
            DispatchMessageW(ref msg);
        }

        var del = BuildData();
        Shell_NotifyIconW(NimDelete, ref del);

        if (_hIcon != IntPtr.Zero)
        {
            DestroyIcon(_hIcon);
            _hIcon = IntPtr.Zero;
        }

        UnregisterClassW(_className, hInstance);
    }

    private static void Log(string message)
    {
        try
        {
            var dir = System.IO.Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WindGird");
            System.IO.Directory.CreateDirectory(dir);
            System.IO.File.AppendAllText(System.IO.Path.Combine(dir, "tray.log"),
                DateTime.Now.ToString("HH:mm:ss.fff") + "  " + message + Environment.NewLine);
        }
        catch
        {
            // 日志失败忽略
        }
    }

    private NotifyIconData BuildData() => new()
    {
        cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
        hWnd = _hwnd,
        uID = 1,
        uCallbackMessage = TrayCallbackMessage,
        hIcon = _hIcon,
        szTip = string.Empty,
        szInfo = string.Empty,
        szInfoTitle = string.Empty
    };

    private IntPtr WindowProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        switch (msg)
        {
            case TrayCallbackMessage:
            {
                var evt = (int)lParam.ToInt64();
                if (evt is WmLButtonDblClk or WmLButtonUp)
                {
                    Dispatch(_onOpen);
                }
                else if (evt == WmRButtonUp)
                {
                    ShowMenu(hwnd);
                }

                return IntPtr.Zero;
            }

            case WmDestroy:
                PostQuitMessage(0);
                return IntPtr.Zero;
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    private void ShowMenu(IntPtr hwnd)
    {
        var menu = CreatePopupMenu();
        if (menu == IntPtr.Zero)
        {
            return;
        }

        AppendMenuW(menu, MfString, MenuOpen, _openText);

        if (_sandboxText is not null && _onSandbox is not null)
        {
            AppendMenuW(menu, MfString, MenuSandbox, _sandboxText);
        }

        // 暂停/恢复实时防护：文案每次右键现取，能反映当前状态
        if (_pauseText is not null)
        {
            AppendMenuW(menu, MfString, MenuPause, _pauseText());
        }

        AppendMenuW(menu, MfSeparator, 0, null);
        AppendMenuW(menu, MfString, MenuExit, _exitText);

        GetCursorPos(out var pt);

        // 不先置前台，菜单点外面不会消失（Shell_NotifyIcon 的经典处理）
        SetForegroundWindow(hwnd);
        var cmd = (int)TrackPopupMenu(menu, TpmReturnCmd | TpmRightButton, pt.X, pt.Y, 0, hwnd, IntPtr.Zero);
        PostMessageW(hwnd, WmNull, IntPtr.Zero, IntPtr.Zero);
        DestroyMenu(menu);

        if (cmd == MenuOpen)
        {
            Dispatch(_onOpen);
        }
        else if (cmd == MenuSandbox && _onSandbox is not null)
        {
            Dispatch(_onSandbox);
        }
        else if (cmd == MenuPause && _onPause is not null)
        {
            Dispatch(_onPause);
        }
        else if (cmd == MenuExit)
        {
            Dispatch(_onExit);
        }
    }

    private static void Dispatch(Action action)
    {
        var queue = App.MainWindow?.DispatcherQueue;
        if (queue is null)
        {
            return;
        }

        queue.TryEnqueue(() =>
        {
            try
            {
                action();
            }
            catch
            {
                // 托盘回调失败不应影响进程
            }
        });
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        if (_hwnd != IntPtr.Zero)
        {
            PostMessageW(_hwnd, WmDestroy, IntPtr.Zero, IntPtr.Zero);
            _hwnd = IntPtr.Zero;
        }
    }

    // ================= Win32 =================

    private delegate IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WndClassEx
    {
        public uint cbSize;
        public uint style;
        public WndProc lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;

        public uint dwState;
        public uint dwStateMask;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;

        public uint uVersion;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;

        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Msg
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int ptX;
        public int ptY;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Point
    {
        public int X;
        public int Y;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NotifyIconData lpData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassExW(ref WndClassEx lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool UnregisterClassW(string lpClassName, IntPtr hInstance);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowExW(int dwExStyle, string lpClassName, string lpWindowName, int dwStyle,
        int x, int y, int nWidth, int nHeight, IntPtr hWndParent, IntPtr hMenu, IntPtr hInstance, IntPtr lpParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out Msg lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref Msg lpMsg);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DispatchMessageW(ref Msg lpMsg);

    [DllImport("user32.dll")]
    private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int nExitCode);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadImageW(IntPtr hInst, string name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    private static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool AppendMenuW(IntPtr hMenu, uint uFlags, int uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll")]
    private static extern bool DestroyMenu(IntPtr hMenu);

    [DllImport("user32.dll")]
    private static extern uint TrackPopupMenu(IntPtr hMenu, uint uFlags, int x, int y, int nReserved, IntPtr hWnd, IntPtr prcRect);

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out Point lpPoint);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string? lpModuleName);
}

