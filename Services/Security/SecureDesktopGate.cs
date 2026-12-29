using System.Threading;
using System.Runtime.InteropServices;

namespace WindGird.UI.Services.Security;

/// <summary>
/// 危险操作的人机验证闸门，两种运行模式：
///
/// A. 独立桌面模式（首选）：CreateDesktopW 建一个只属于本进程的内核桌面对象，
///    SwitchDesktop 把输入桌面整体切过去。门窗口建在这个桌面上，
///    位于 Default 桌面的一切窗口既收不到键鼠、也压不住它（Alt+Tab / SetForegroundWindow 都无效），
///    截屏、录屏、远程桌面镜像都抓不到这一屏 —— 所以在这个模式下窗口不需要再单独排截屏。
///
/// B. 同桌面遮罩模式（降级）：在 Default 桌面上铺全屏、置顶、不进 Alt+Tab，
///    吞掉全部鼠标消息与 WM_CLOSE，只认 Esc / Enter / Back。
///    这个模式**必须允许被截屏**：远程软件（ToDesk / 向日葵 / RDP）就是靠抓屏工作的，
///    一旦对它设 WDA_EXCLUDEFROMCAPTURE，远程用户看到的是纯黑或纯白，直接失去操作能力。
///
/// 两种模式的共同点：验证码 6 位随机、最多 3 次、超时 300 秒、点空白处不关闭也不计数。
///
/// 关键教训（2026-12-11 实测）：在远程会话里切到 A 模式，用户那一侧的画面会停在
/// Default 桌面的残留帧上——看着像"白屏"，实际门窗口在另一个桌面上正常绘制，
/// 但用户既看不见也敲不进去。所以 A 模式必须有"沉默检测"：
/// 起来后 20 秒内没收到任何一个按键/鼠标，就判定"用户看不到这个桌面"，
/// 自动切回 Default 并改用 B 模式重跑一遍，绝不能把人锁在门后。
/// </summary>
public static class SecureDesktopGate
{
    public enum Result
    {
        Confirmed,
        Cancelled,
        Unavailable,

        /// <summary>门桌面起来了但 20 秒无人输入，判定用户看不见它；调用方应改用遮罩模式重试。</summary>
        DesktopInvisible,
    }

    private const uint DesktopAllAccess = 0x000F01FF;
    private const uint DesktopSwitchDesktop = 0x0100;
    private const uint WdaExcludeFromCapture = 0x00000011;
    private const int WsExTopmost = 0x00000008;
    private static readonly IntPtr HwndTopmost = new(-1);
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoActivate = 0x0010;

    private const int WmDestroy = 0x0002;
    private const int WmPaint = 0x000F;
    private const int WmClose = 0x0010;
    private const int WmKeyDown = 0x0100;
    private const int WmChar = 0x0102;
    private const int WmTimer = 0x0113;
    private const int WmEraseBkgnd = 0x0014;

    /// <summary>后台看门线程投递给窗口线程的自定义消息（超时 / 不可见 / 收尾销毁）。</summary>
    private const int WmAppTick = 0x8001;

    private const int VkBack = 0x08;
    private const int VkReturn = 0x0D;
    private const int VkEscape = 0x1B;

    private static int _counter;

    public static Task<Result> ConfirmAsync(string title, string message) =>
        ConfirmAsync(title, message, TimeSpan.FromSeconds(300), 3);

    public static async Task<Result> ConfirmAsync(string title, string message, TimeSpan timeout, int maxAttempts)
    {
        // 默认在同桌面做遮罩；只有用户显式打开"独立内核桌面"实验项才切桌面。
        // 实测在这台机器上切桌面会有两个致命问题：远程软件镜像不到门桌面（白屏），
        // 以及门桌面没有 DWM 合成、GDI 全屏自绘会把消息循环拖死。可用性优先。
        var first = await RunOnGateThread(title, message, timeout, maxAttempts,
            allowDesktop: AppSettings.Current.UseIndependentDesktop).ConfigureAwait(false);
        if (first != Result.DesktopInvisible)
        {
            return first;
        }

        // 门桌面起来了，但 20 秒没人输入：几乎可以断定用户那一侧看不见这个桌面
        // （远程软件只镜像 Default 桌面）。切回来、换遮罩模式再问一次，绝不把人留在门后。
        AuditLog.Write("gate", "fallback-overlay", true, "门桌面无输入，改用同桌面遮罩重新验证");
        return await RunOnGateThread(title, message, timeout, maxAttempts, allowDesktop: false).ConfigureAwait(false);
    }

    /// <summary>在独立 STA 线程上跑一遍闸门。桌面模式失败会自己切回来，由调用方决定要不要换遮罩重试。</summary>
    private static Task<Result> RunOnGateThread(string title, string message, TimeSpan timeout, int maxAttempts, bool allowDesktop)
    {
        var tcs = new TaskCompletionSource<Result>(TaskCreationOptions.RunContinuationsAsynchronously);

        var thread = new Thread(() =>
        {
            Result result;
            try
            {
                result = RunGate(title, message, timeout, maxAttempts, allowDesktop);
            }
            catch (Exception ex)
            {
                AuditLog.Write("gate", "exception", false, ex.GetType().Name + ": " + ex.Message);
                result = Result.Unavailable;
            }

            tcs.TrySetResult(result);
        })
        {
            IsBackground = true,
            Name = allowDesktop ? "WindGird.SecureGate" : "WindGird.SecureGateOverlay"
        };

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return tcs.Task;
    }

    private static Result RunGate(string title, string message, TimeSpan timeout, int maxAttempts, bool allowDesktop)
    {
        // 三层防护，按能力降级：
        //   A. 首选独立桌面：CreateDesktopW + SwitchDesktop，切成功后 OpenInputDesktop 必须报我们刚建的名字。
        //   B. 切不过去 / 用户看不见 就在当前桌面做全屏遮罩。
        //   C. 拿不到原桌面句柄就绝不切 —— 切过去切不回来才是最糟的。
        var desktopName = "WindGirdGate_" + Guid.NewGuid().ToString("N")[..10] + "_" + Interlocked.Increment(ref _counter);
        var hDesk = IntPtr.Zero;
        var hOriginal = IntPtr.Zero;
        var desktopActive = false;

        if (allowDesktop)
        {
            hDesk = CreateDesktopW(desktopName, IntPtr.Zero, IntPtr.Zero, 0, DesktopAllAccess, IntPtr.Zero);

            if (hDesk != IntPtr.Zero)
            {
                hOriginal = OpenInputDesktop(0, false, DesktopAllAccess);
                if (hOriginal == IntPtr.Zero)
                {
                    hOriginal = OpenDesktopW("Default", 0, false, DesktopAllAccess);
                }

                if (hOriginal == IntPtr.Zero)
                {
                    AuditLog.Write("gate", "no-original-desktop", false, "拿不到原桌面句柄，放弃切桌面");
                    CloseDesktop(hDesk);
                    hDesk = IntPtr.Zero;
                }
                else if (SetThreadDesktop(hDesk) && SwitchDesktop(hDesk) && IsActiveDesktop(desktopName))
                {
                    desktopActive = true;
                    GateSentinel.Arm(desktopName, "Default");
                    AuditLog.Write("gate", "desktop", true, desktopName);
                }
                else
                {
                    AuditLog.Write("gate", "desktop-ineffective", false, $"err={Marshal.GetLastWin32Error()}，改用全屏遮罩");
                    SetThreadDesktop(hOriginal);
                }
            }
        }

        if (!desktopActive)
        {
            AuditLog.Write("gate", "overlay", true, "全屏遮罩模式");
        }

        try
        {
            var window = new GateWindow(title, message, timeout, maxAttempts, hDesk, desktopActive);

            bool? result;
            try
            {
                result = window.Run();
            }
            catch (Exception ex)
            {
                AuditLog.Write("gate", "run-exception", false, ex.GetType().Name + ": " + ex.Message);
                return desktopActive ? Result.DesktopInvisible : Result.Unavailable;
            }

            if (window.DesktopSilent)
            {
                AuditLog.Write("gate", "desktop-silent", false,
                    $"门桌面 {window.Lifetime.TotalSeconds:0.0}s 内无任何输入，判定用户看不见");
                return Result.DesktopInvisible;
            }

            if (result is null)
            {
                AuditLog.Write("gate", "window-null", false, $"err={Marshal.GetLastWin32Error()}");
                return Result.Unavailable;
            }

            AuditLog.Write("gate", "done", true,
                $"{(result.Value ? "confirmed" : "cancel")} mode={(desktopActive ? "desktop" : "overlay")} life={window.Lifetime.TotalSeconds:0.0}s");

            return result.Value ? Result.Confirmed : Result.Cancelled;
        }
        finally
        {
            if (desktopActive && hOriginal != IntPtr.Zero)
            {
                // 顺序很重要：先确实把桌面切回去，成功之后再解除看门。
                // 反过来写（先 Disarm 再切）一旦这一步失败，就没有任何进程能兜底了。
                var restored = GateSentinel.SwitchTo("Default") || SwitchToHandle(hOriginal);
                if (restored)
                {
                    GateSentinel.Disarm();
                    AuditLog.Write("gate", "restore", true, "已切回原桌面");
                }
                else
                {
                    AuditLog.Write("gate", "restore-failed", false, "切回原桌面失败，保留 gate.lock 交给看门进程");
                }

                // 线程还挂在门桌面上时 CloseDesktop 不会真正销毁它，先切回原桌面再关。
                SetThreadDesktop(hOriginal);
            }

            if (hOriginal != IntPtr.Zero)
            {
                CloseDesktop(hOriginal);
            }

            if (hDesk != IntPtr.Zero)
            {
                CloseDesktop(hDesk);
            }
        }
    }

    /// <summary>用已持有的原桌面句柄切回，重试几轮；桌面句柄本身不重新打开。</summary>
    private static bool SwitchToHandle(IntPtr hOriginal)
    {
        for (var attempt = 0; attempt < 6; attempt++)
        {
            if (SwitchDesktop(hOriginal) && !IsGateDesktopActive())
            {
                return true;
            }

            Thread.Sleep(250);
        }

        return !IsGateDesktopActive();
    }

    /// <summary>当前输入桌面的名字，供审计与自检使用。</summary>
    public static string CurrentInputDesktopName()
    {
        var h = OpenInputDesktop(0, false, 0x0001);
        if (h == IntPtr.Zero)
        {
            return "<none>";
        }

        try
        {
            var sb = new System.Text.StringBuilder(256);
            return GetUserObjectInformationW(h, 2, sb, 512, out _) ? sb.ToString() : "<unknown>";
        }
        finally
        {
            CloseDesktop(h);
        }
    }

    /// <summary>当前输入桌面是不是我们的门桌面。</summary>
    internal static bool IsGateDesktopActive()
    {
        var h = OpenInputDesktop(0, false, 0x0001);
        if (h == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            var sb = new System.Text.StringBuilder(256);
            return GetUserObjectInformationW(h, 2, sb, 512, out _)
                   && sb.ToString().StartsWith("WindGirdGate_", StringComparison.Ordinal);
        }
        finally
        {
            CloseDesktop(h);
        }
    }

    /// <summary>确认输入桌面已经换成了我们建的那个（而不是 API 说成功、实际没动）。</summary>
    private static bool IsActiveDesktop(string name)
    {
        var h = OpenInputDesktop(0, false, 0x0001 /* DESKTOP_READOBJECTS */);
        if (h == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            var sb = new System.Text.StringBuilder(256);
            return GetUserObjectInformationW(h, 2 /* UOI_NAME */, sb, 512, out _)
                   && string.Equals(sb.ToString(), name, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CloseDesktop(h);
        }
    }

    /// <summary>一个运行在安全桌面上的原生窗口：负责绘制、按键收集与校验。</summary>
    private sealed class GateWindow
    {
        private readonly string _title;
        private readonly string _message;
        private readonly string _code;
        private readonly TimeSpan _timeout;
        private readonly int _maxAttempts;
        private readonly DateTime _deadline;

        private readonly char[] _input = new char[6];
        private int _inputLength;
        private int _lastShownSeconds = -1;

        /// <summary>Fail() 之后留给用户看清失败原因的收尾时刻（由 WM_TIMER 在主线程执行销毁）。</summary>
        private DateTime _closeAt;



        /// <summary>独立线程上的看门定时器：负责超时与"看不见"判定，窗口线程只负责执行结论。</summary>
        private System.Threading.Timer? _watchdog;

        /// <summary>上次检查/抢回门桌面的时刻，避免每 500ms 都做一次 syscall。</summary>
        private DateTime _lastDesktopCheck;
        private int _attempts;
        private string _error = string.Empty;
        private bool _finished;

        private IntPtr _hwnd;
        private readonly WndProc _proc;
        private readonly string _className = "WindGirdGateWnd_" + Guid.NewGuid().ToString("N")[..8];

        private DateTime _startedAt;

        /// <summary>门桌面上是否真的收到过人类输入（按键或鼠标）。用来识别"用户根本看不见这个桌面"。</summary>
        private bool _sawUserInput;

        /// <summary>门桌面起来后一直没人动，被判定为不可见而主动放弃。</summary>
        private bool _desktopSilent;

        /// <summary>是否因为"门桌面不可见"而放弃，调用方据此改走遮罩模式。</summary>
        public bool DesktopSilent => _desktopSilent;

        /// <summary>门桌面起来后多久收不到任何输入就判定用户看不见。远程软件只镜像 Default 桌面，这个判定是必需的。</summary>
        private static readonly TimeSpan SilentThreshold = ReadSilentThreshold();

        private static TimeSpan ReadSilentThreshold()
        {
            // 默认 45 秒：够人读完提示、想清楚、再决定要不要继续，
            // 又不至于让"用户根本看不见这个桌面"的情况干等太久。
            // 自检（--gate-selftest）会用环境变量压到 5 秒，免得每次验证都等半天。
            var raw = Environment.GetEnvironmentVariable("WINDGIRD_GATE_SILENT_SEC");
            return int.TryParse(raw, out var seconds) && seconds >= 3 && seconds <= 120
                ? TimeSpan.FromSeconds(seconds)
                : TimeSpan.FromSeconds(45);
        }

        /// <summary>是不是用户自己点了取消（Esc）或失败退出；用于区分"被外力干掉"。</summary>
        public bool ExplicitCancel { get; private set; }

        public TimeSpan Lifetime =>
            _startedAt == default ? TimeSpan.Zero : DateTime.UtcNow - _startedAt;

        private IntPtr _fontTitle;
        private IntPtr _fontBody;
        private IntPtr _fontCode;
        private IntPtr _fontDigit;
        private IntPtr _fontHint;

        /// <summary>跟随系统浅色/深色，决定这扇门是白卡片还是深色卡片。</summary>
        private readonly bool _light = SystemUsesLightTheme();

        private static bool SystemUsesLightTheme()
        {
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
                if (key?.GetValue("AppsUseLightTheme") is int v)
                {
                    return v != 0;
                }
            }
            catch
            {
                // 读不到就按浅色：白卡片在深色壁纸上也正常，近黑全屏在浅色系统上非常突兀
            }

            return true;
        }

        private IntPtr _hMouseHook;
        private IntPtr _hKeyHook;
        private HookProc? _mouseProc;
        private HookProc? _keyProc;

        private readonly IntPtr _desk;
        private readonly bool _desktopActive;

        public GateWindow(string title, string message, TimeSpan timeout, int maxAttempts, IntPtr desk, bool desktopActive)
        {
            _desk = desk;
            _desktopActive = desktopActive;
            _title = title;
            _message = message;
            _timeout = timeout;
            _maxAttempts = Math.Max(1, maxAttempts);
            _deadline = DateTime.UtcNow + timeout;

            var value = System.Security.Cryptography.RandomNumberGenerator.GetInt32(100000, 1000000);
            _code = value.ToString();

            _proc = WindowProc;
        }

        public bool? Run()
        {
            var hInstance = GetModuleHandleW(null);

            var wc = new WndClassEx
            {
                cbSize = (uint)Marshal.SizeOf<WndClassEx>(),
                style = 0,
                lpfnWndProc = _proc,
                hInstance = hInstance,
                lpszClassName = _className
            };

            if (RegisterClassExW(ref wc) == 0)
            {
                return null;
            }

            var vx = GetSystemMetrics(76);   // SM_XVIRTUALSCREEN
            var vy = GetSystemMetrics(77);   // SM_YVIRTUALSCREEN
            var width = GetSystemMetrics(78); // SM_CXVIRTUALSCREEN
            var height = GetSystemMetrics(79);// SM_CYVIRTUALSCREEN

            _hwnd = CreateWindowExW(
                WsExTopmost | 0x80 /* WS_EX_TOOLWINDOW：不进 Alt+Tab */, _className, _title,
                unchecked((int)0x90000000) /* WS_POPUP | WS_VISIBLE */,
                vx, vy, width, height,
                IntPtr.Zero, IntPtr.Zero, hInstance, IntPtr.Zero);

            if (_hwnd == IntPtr.Zero)
            {
                return null;
            }

            AuditLog.Write("gate", "step", true, "window-created");

            // 只在门桌面上开排截屏。门桌面本身就不在任何镜像/截屏链路里，这里是双保险。
            // 遮罩模式绝不能开：远程软件靠抓屏工作，开了用户就只看到黑框/白框，
            // 既读不到验证码也没法输入 —— 那才是真正把人锁死。
            if (_desktopActive)
            {
                SetWindowDisplayAffinity(_hwnd, WdaExcludeFromCapture);
            }

            _fontTitle = CreateFontW(-34, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");
            _fontBody = CreateFontW(-17, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");
            _fontCode = CreateFontW(-52, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, "Consolas");
            _fontDigit = CreateFontW(-32, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, "Consolas");
            _fontHint = CreateFontW(-14, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");

            AuditLog.Write("gate", "step", true, "fonts-ready");
            ShowWindow(_hwnd, 5);
            AuditLog.Write("gate", "step", true, "shown");
            // 新桌面上"前台窗口"这个概念是空的，SetForegroundWindow 经常被系统拒掉，
            // 结果就是用户能看见门、却敲不进任何字符。这里连抢三次，并用 AttachThreadInput 兜底，
            // 最后把实际拿到没拿到写进审计，出问题能直接看出来。
            SetForegroundWindow(_hwnd);
            SetActiveWindow(_hwnd);
            SetFocus(_hwnd);
            for (var attempt = 0; attempt < 3 && GetForegroundWindow() != _hwnd; attempt++)
            {
                var tid = GetWindowThreadProcessId(_hwnd, out _);
                var cur = GetCurrentThreadId();
                if (tid != cur)
                {
                    AttachThreadInput(cur, tid, true);
                }

                SetForegroundWindow(_hwnd);
                SetActiveWindow(_hwnd);
                SetFocus(_hwnd);

                if (tid != cur)
                {
                    AttachThreadInput(cur, tid, false);
                }

                Thread.Sleep(80);
            }

            AuditLog.Write("gate", "focus", GetForegroundWindow() == _hwnd,
                $"fg=0x{GetForegroundWindow():X} self=0x{_hwnd:X}");

            var timerId = SetTimer(_hwnd, 1, 500, IntPtr.Zero);
            _startedAt = DateTime.UtcNow;
            AuditLog.Write("gate", "timer", timerId != IntPtr.Zero,
                $"id=0x{timerId:X} err={Marshal.GetLastWin32Error()}");

            // 真正的看门人不在窗口线程上：门桌面没有 DWM 合成，一次全屏 GDI 重绘要几百毫秒，
            // WM_TIMER 会被绘制饿死（实测 5 秒后连一条日志都写不出来）。
            // 所以超时/不可见判定交给独立线程，只把结论 PostMessage 回窗口线程执行。
            _watchdog = new Timer(WatchdogTick, null, 500, 500);

            if (!_desktopActive)
            {
                // 遮罩模式下低级钩子是唯一能挡住 Alt+Tab / Win 键 / 点到别处的手段。
                // 门桌面模式坚决不装：实测在门桌面装 WH_MOUSE_LL / WH_KEYBOARD_LL 会让进程无痕消失。
                InstallHooks();
            }

            while (GetMessageW(out var msg, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref msg);
                DispatchMessageW(ref msg);
            }

            KillTimer(_hwnd, 1);
            RemoveHooks();
            _watchdog?.Dispose();
            _watchdog = null;

            foreach (var font in new[] { _fontTitle, _fontBody, _fontCode, _fontDigit, _fontHint })
            {
                if (font != IntPtr.Zero)
                {
                    DeleteObject(font);
                }
            }

            UnregisterClassW(_className, hInstance);
            return _result;
        }

        private bool? _result;

        /// <summary>看门线程：只做判断，动作一律 PostMessage 回窗口线程。</summary>
        private void WatchdogTick(object? state)
        {
            var hwnd = _hwnd;
            if (hwnd == IntPtr.Zero)
            {
                return;
            }

            if (!_finished)
            {
                if (DateTime.UtcNow >= _deadline)
                {
                    PostMessageW(hwnd, WmAppTick, new IntPtr(1), IntPtr.Zero);
                    return;
                }

                if (_desktopActive && !_sawUserInput && DateTime.UtcNow - _startedAt >= SilentThreshold)
                {
                    PostMessageW(hwnd, WmAppTick, new IntPtr(2), IntPtr.Zero);
                }

                return;
            }

            if (_closeAt != default && DateTime.UtcNow >= _closeAt)
            {
                PostMessageW(hwnd, WmAppTick, new IntPtr(3), IntPtr.Zero);
            }
        }

        private IntPtr WindowProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
        {
            switch (msg)
            {
                case WmEraseBkgnd:
                    return 1;

                case WmPaint:
                    Paint(hwnd);
                    return IntPtr.Zero;

                case WmAppTick:
                {
                    // 结论由看门线程算好、这里只执行，保证所有窗口操作都在窗口线程上。
                    switch (wParam.ToInt32())
                    {
                        case 1:
                            Fail("验证超时，已取消本次操作。");
                            break;
                        case 2:
                            AbandonInvisibleDesktop();
                            break;
                        case 3:
                            var destroyed = DestroyWindow(hwnd);
                            AuditLog.Write("gate", "timer-destroy", destroyed, $"err={Marshal.GetLastWin32Error()}");
                            break;
                    }

                    return IntPtr.Zero;
                }

                case WmTimer:
                    // 只做保活与倒计时刷新。超时/不可见判定已经移到看门线程，
                    // 不能再依赖这条路径——门桌面上一次重绘就要几百毫秒，WM_TIMER 会被饿死。
                    if (_finished)
                    {
                        return IntPtr.Zero;
                    }

                    KeepOnTop(hwnd);

                    var seconds = Math.Max(0, (int)(_deadline - DateTime.UtcNow).TotalSeconds);
                    if (seconds != _lastShownSeconds)
                    {
                        _lastShownSeconds = seconds;

                        // 门桌面没有 DWM 合成，全屏重绘很贵，跟着秒数刷新会把输入都卡掉；
                        // 那里的倒计时提示故意不显示秒数，也就不需要刷新。
                        if (!_desktopActive)
                        {
                            InvalidateRect(hwnd, IntPtr.Zero, false);
                        }
                    }

                    return IntPtr.Zero;

                case WmChar:
                {
                    _sawUserInput = true;
                    var ch = (char)(wParam.ToInt64() & 0xFFFF);
                    if (ch >= '0' && ch <= '9' && _inputLength < 6)
                    {
                        _input[_inputLength++] = ch;
                        _error = string.Empty;
                        InvalidateRect(hwnd, IntPtr.Zero, false);
                    }

                    return IntPtr.Zero;
                }

                case WmKeyDown:
                {
                    _sawUserInput = true;
                    var vk = wParam.ToInt32();
                    if (vk == VkBack)
                    {
                        if (_inputLength > 0)
                        {
                            _input[--_inputLength] = '\0';
                        }

                        InvalidateRect(hwnd, IntPtr.Zero, false);
                    }
                    else if (vk == VkReturn)
                    {
                        Verify(hwnd);
                    }
                    else if (vk == VkEscape)
                    {
                        Cancel();
                    }

                    return IntPtr.Zero;
                }

                case 0x0201: // WM_LBUTTONDOWN
                case 0x0202: // WM_LBUTTONUP
                case 0x0203: // WM_LBUTTONDBLCLK
                case 0x0204: // WM_RBUTTONDOWN
                case 0x0205: // WM_RBUTTONUP
                case 0x0206: // WM_RBUTTONDBLCLK
                case 0x0207: // WM_MBUTTONDOWN
                case 0x0208: // WM_MBUTTONUP
                case 0x0209: // WM_MBUTTONDBLCLK
                case 0x007B: // WM_CONTEXTMENU
                    // 验证窗口是全屏的，点哪儿都算点自己身上：
                    // 一律吞掉，不响应、不关闭、不弹右键菜单。
                    // 但"能点到"本身是有用信息：说明这一屏确实送到了用户眼前。
                    _sawUserInput = true;
                    return IntPtr.Zero;

                case WmClose:
                    // 外部（Alt+F4、taskkill、其它进程的 WM_CLOSE）一律不认，
                    // 只允许 Esc 主动取消，避免验证窗口被顺手关掉。
                    return IntPtr.Zero;

                case WmDestroy:
                    PostQuitMessage(0);
                    return IntPtr.Zero;
            }

            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }

        /// <summary>
        /// 防抢占：输入桌面被切走、或焦点被抢到别的窗口时，立刻把桌面和焦点抢回来。
        /// 每 500ms 跑一次。只能防"顺手切走"，防不住同权限的恶意程序——那要内核驱动。
        /// </summary>
        private void KeepOnTop(IntPtr hwnd)
        {
            if (_desktopActive)
            {
                // 门桌面是独占的：别的窗口根本不在当前输入桌面上，既压不住也点不到它，
                // 所以这里不调用 SetWindowPos —— 那会不停触发全屏重绘，
                // 而门桌面上一次重绘要几百毫秒，足够把消息循环饿死。
                // 只做两件事：确认输入桌面没被切走、确认键盘焦点还在自己身上。
                if (_desk != IntPtr.Zero && DateTime.UtcNow - _lastDesktopCheck > TimeSpan.FromSeconds(2))
                {
                    _lastDesktopCheck = DateTime.UtcNow;
                    if (!IsGateDesktopActive())
                    {
                        SwitchDesktop(_desk);
                    }
                }

                if (GetForegroundWindow() != hwnd)
                {
                    SetForegroundWindow(hwnd);
                    SetFocus(hwnd);
                }

                return;
            }

            // 只有前台窗口不是自己时才重设置顶/焦点，避免每 500ms 无条件 SetWindowPos 造成全屏重绘闪烁。
            if (GetForegroundWindow() != hwnd)
            {
                SetWindowPos(hwnd, HwndTopmost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate);
                SetForegroundWindow(hwnd);
                SetFocus(hwnd);
            }
        }

        /// <summary>装全局钩子：鼠标/键盘事件如果目标不是本窗口，就地吞掉。</summary>
        private void InstallHooks()
        {
            _mouseProc = MouseHookProc;
            _keyProc = KeyHookProc;
            _hMouseHook = SetWindowsHookExW(14 /* WH_MOUSE_LL */, _mouseProc, IntPtr.Zero, 0);
            _hKeyHook = SetWindowsHookExW(13 /* WH_KEYBOARD_LL */, _keyProc, IntPtr.Zero, 0);
        }

        private void RemoveHooks()
        {
            if (_hMouseHook != IntPtr.Zero)
            {
                UnhookWindowsHookEx(_hMouseHook);
                _hMouseHook = IntPtr.Zero;
            }

            if (_hKeyHook != IntPtr.Zero)
            {
                UnhookWindowsHookEx(_hKeyHook);
                _hKeyHook = IntPtr.Zero;
            }

            _mouseProc = null;
            _keyProc = null;
        }

        private IntPtr MouseHookProc(int nCode, IntPtr wParam, IntPtr lParam)
        {
            if (nCode >= 0 && _hwnd != IntPtr.Zero)
            {
                var info = Marshal.PtrToStructure<Msllhookstruct>(lParam);
                var target = WindowFromPoint(info.pt);
                if (!IsOurs(target))
                {
                    // 点到验证窗口以外的地方：直接吞掉，别的窗口收不到这一下
                    return new IntPtr(1);
                }
            }

            return CallNextHookEx(IntPtr.Zero, nCode, wParam, lParam);
        }

        private IntPtr KeyHookProc(int nCode, IntPtr wParam, IntPtr lParam)
        {
            if (nCode >= 0 && _hwnd != IntPtr.Zero && GetForegroundWindow() != _hwnd)
            {
                // 焦点不在验证窗口时，键盘也挡住（防 Win 键、Alt+Tab 之类把桌面切走）
                return new IntPtr(1);
            }

            return CallNextHookEx(IntPtr.Zero, nCode, wParam, lParam);
        }

        private bool IsOurs(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero)
            {
                return false;
            }

            if (hwnd == _hwnd)
            {
                return true;
            }

            // 子窗口（本窗口没有任何子窗口，这里只为稳妥）
            var root = GetAncestor(hwnd, 2 /* GA_ROOT */);
            return root == _hwnd;
        }

        private void Verify(IntPtr hwnd)
        {
            if (_finished)
            {
                return;
            }

            var entered = new string(_input, 0, _inputLength);
            if (entered.Length == 6 && entered == _code)
            {
                _finished = true;
                _result = true;
                DestroyWindow(hwnd);
                return;
            }

            _attempts++;
            Array.Clear(_input);
            _inputLength = 0;

            if (_attempts >= _maxAttempts)
            {
                Fail($"验证码错误 {_attempts} 次，已取消本次操作。");
                return;
            }

            _error = $"验证码不正确，还可尝试 {_maxAttempts - _attempts} 次";
            InvalidateRect(hwnd, IntPtr.Zero, false);
        }

        /// <summary>
        /// 门桌面起来了却一直收不到输入：判定这一屏没送到用户眼前，主动放弃并退出。
        /// 返回 null 让 RunGate 走"切回原桌面 → 换遮罩模式重来"，不是把用户关在门外。
        /// </summary>
        private void AbandonInvisibleDesktop()
        {
            if (_finished)
            {
                return;
            }

            _desktopSilent = true;
            _finished = true;
            _result = null;
            ExplicitCancel = false;
            DestroyWindow(_hwnd);
        }

        private void Fail(string reason)
        {
            if (_finished)
            {
                return;
            }

            _finished = true;
            _result = false;
            ExplicitCancel = true;
            _error = reason;
            InvalidateRect(_hwnd, IntPtr.Zero, false);
            AuditLog.Write("gate", "fail", false, reason);

            // 关键：DestroyWindow 只能在创建窗口的那个线程调用。
            // 以前这里起了个后台线程睡 900ms 再 DestroyWindow，结果调用失败、窗口关不掉，
            // 消息循环永远转下去，用户就被留在门桌面上一片空白。
            // 现在只登记一个收尾时刻，由 WM_TIMER（主线程）负责销毁。
            _closeAt = DateTime.UtcNow.AddMilliseconds(900);
        }

        private void Cancel()
        {
            if (_finished)
            {
                return;
            }

            _finished = true;
            _result = false;
            ExplicitCancel = true;
            DestroyWindow(_hwnd);
        }

        private bool _paintLogged;

        private void Paint(IntPtr hwnd)
        {
            var realHdc = BeginPaint(hwnd, out var ps);
            if (realHdc == IntPtr.Zero)
            {
                AuditLog.Write("gate", "paint", false, "hdc=0");
                return;
            }

            if (!_paintLogged)
            {
                _paintLogged = true;
                AuditLog.Write("gate", "paint", true, "begin-buffered");
            }

            var width = Math.Max(1, GetSystemMetrics(0));
            var height = Math.Max(1, GetSystemMetrics(1));
            var memDc = CreateCompatibleDC(realHdc);
            var memBmp = IntPtr.Zero;
            var oldBmp = IntPtr.Zero;
            if (memDc != IntPtr.Zero)
            {
                memBmp = CreateCompatibleBitmap(realHdc, width, height);
                if (memBmp != IntPtr.Zero)
                {
                    oldBmp = SelectObject(memDc, memBmp);
                }
                else
                {
                    DeleteDC(memDc);
                    memDc = IntPtr.Zero;
                }
            }

            // 双缓冲创建失败时退回直接绘制，至少保证验证窗口可用而不是空白。
            var hdc = (memDc != IntPtr.Zero && oldBmp != IntPtr.Zero) ? memDc : realHdc;

            try
            {

                // 配色跟随系统（浅色/深色），而不是跟着应用主题走。
                // 以前这里写死深色：系统是浅色的人一弹出就撞见一整块近黑的全屏，确实难看。
                var bg = CreateSolidBrush(_light ? Rgb(0xF4, 0xF6, 0xF8) : Rgb(0x0B, 0x0F, 0x14));
                var full = new Rect { Left = 0, Top = 0, Right = width, Bottom = height };
                FillRect(hdc, ref full, bg);
                DeleteObject(bg);

                const int panelW = 772;
                const int panelH = 478;
                var panelX = (width - panelW) / 2;
                var panelY = (height - panelH) / 2;

                // 落影：GDI 没有 alpha 通道，用两层同心放大的圆角矩形模拟柔和投影。
                // 必须四边等距，否则会像一块错位的灰板糊在右下角。
                var shadeOuter = CreateSolidBrush(_light ? Rgb(0xE9, 0xEC, 0xF0) : Rgb(0x06, 0x09, 0x0D));
                var shadeInner = CreateSolidBrush(_light ? Rgb(0xEF, 0xF1, 0xF4) : Rgb(0x08, 0x0C, 0x11));
                var nullPen = CreatePen(5 /* PS_NULL */, 0, 0);
                var ob0 = SelectObject(hdc, shadeOuter);
                var op0 = SelectObject(hdc, nullPen);
                RoundRect(hdc, panelX - 10, panelY - 10, panelX + panelW + 10, panelY + panelH + 14, 30, 30);
                SelectObject(hdc, shadeInner);
                RoundRect(hdc, panelX - 5, panelY - 5, panelX + panelW + 5, panelY + panelH + 8, 24, 24);
                SelectObject(hdc, op0);
                SelectObject(hdc, ob0);
                DeleteObject(nullPen);
                DeleteObject(shadeOuter);
                DeleteObject(shadeInner);

                var panelBrush = CreateSolidBrush(_light ? Rgb(0xFF, 0xFF, 0xFF) : Rgb(0x14, 0x1A, 0x22));
                var panelPen = CreatePen(0, 1, _light ? Rgb(0xE1, 0xE5, 0xEA) : Rgb(0x2A, 0x35, 0x42));
                var oldBrush = SelectObject(hdc, panelBrush);
                var oldPen = SelectObject(hdc, panelPen);
                RoundRect(hdc, panelX, panelY, panelX + panelW, panelY + panelH, 18, 18);
                SelectObject(hdc, oldPen);
                SelectObject(hdc, oldBrush);
                DeleteObject(panelPen);
                DeleteObject(panelBrush);

                SetBkMode(hdc, 1);

                // 品牌行：一个 10px 的圆角小方块当 logo，比纯文字更像成品
                var mark = CreateSolidBrush(_light ? Rgb(0x0F, 0x6C, 0xBD) : Rgb(0x5A, 0xC8, 0xFF));
                var markPen = CreatePen(5 /* PS_NULL */, 0, 0);
                var om = SelectObject(hdc, mark);
                var omp = SelectObject(hdc, markPen);
                RoundRect(hdc, panelX + 52, panelY + 36, panelX + 62, panelY + 46, 4, 4);
                SelectObject(hdc, omp);
                SelectObject(hdc, om);
                DeleteObject(markPen);
                DeleteObject(mark);

                SelectObject(hdc, _fontHint);
                SetTextColor(hdc, _light ? Rgb(0x8A, 0x90, 0x99) : Rgb(0x6E, 0x7C, 0x8C));
                var brandRect = new Rect { Left = panelX + 72, Top = panelY + 32, Right = panelX + panelW - 52, Bottom = panelY + 58 };
                DrawTextW(hdc, "WINDGIRD　·　人工确认", -1, ref brandRect, 0x00000000 /* DT_LEFT */);

                // 右上角：剩余尝试次数的小圆点（实心=还能试，空心=已用完）
                var dotFill = CreateSolidBrush(_light ? Rgb(0x0F, 0x6C, 0xBD) : Rgb(0x5A, 0xC8, 0xFF));
                var dotHollow = CreateSolidBrush(_light ? Rgb(0xFF, 0xFF, 0xFF) : Rgb(0x14, 0x1A, 0x22));
                var dotEdge = CreatePen(0, 1, _light ? Rgb(0xC9, 0xCF, 0xD7) : Rgb(0x3A, 0x46, 0x55));
                for (var d = 0; d < _maxAttempts; d++)
                {
                    var cx = panelX + panelW - 52 - (d * 14);
                    var usable = d >= _attempts;
                    var dBrush = usable ? dotFill : dotHollow;
                    var dPen = usable ? dotEdge : dotEdge;
                    var odb = SelectObject(hdc, dBrush);
                    var odp = SelectObject(hdc, dPen);
                    Ellipse(hdc, cx - 4, panelY + 37, cx + 4, panelY + 45);
                    SelectObject(hdc, odp);
                    SelectObject(hdc, odb);
                }
                DeleteObject(dotEdge);
                DeleteObject(dotFill);
                DeleteObject(dotHollow);

                // 标题
                SelectObject(hdc, _fontTitle);
                SetTextColor(hdc, _light ? Rgb(0x17, 0x18, 0x1A) : Rgb(0xF2, 0xF6, 0xFA));
                var titleRect = new Rect { Left = panelX + 52, Top = panelY + 60, Right = panelX + panelW - 52, Bottom = panelY + 112 };
                DrawTextW(hdc, _title, -1, ref titleRect, 0x00000000 /* DT_LEFT */);

                // 说明
                SelectObject(hdc, _fontBody);
                SetTextColor(hdc, _light ? Rgb(0x5C, 0x61, 0x69) : Rgb(0x9A, 0xA6, 0xB4));
                var bodyRect = new Rect { Left = panelX + 52, Top = panelY + 118, Right = panelX + panelW - 52, Bottom = panelY + 170 };
                DrawTextW(hdc, _message, -1, ref bodyRect, 0x00000010 /* DT_WORDBREAK */);

                // 验证码
                SelectObject(hdc, _fontCode);
                SetTextColor(hdc, _light ? Rgb(0x0F, 0x6C, 0xBD) : Rgb(0x5A, 0xC8, 0xFF));
                var codeRect = new Rect { Left = panelX + 52, Top = panelY + 174, Right = panelX + panelW - 52, Bottom = panelY + 244 };
                DrawTextW(hdc, SpacedCode(), -1, ref codeRect, 0x00000001 /* DT_CENTER */ | 0x00000004 /* DT_VCENTER */ | 0x00000020 /* DT_SINGLELINE */);

                // 输入框
                const int boxW = 58;
                const int boxH = 70;
                const int gap = 12;
                var totalW = boxW * 6 + gap * 5;
                var startX = panelX + (panelW - totalW) / 2;
                var boxY = panelY + 266;

                // 输错时整排输入框转红，视觉上能立刻看出"刚才那次没通过"，不用去读小字。
                var errState = _error.Length > 0 && _error.Contains("不正确", StringComparison.Ordinal);

                for (var i = 0; i < 6; i++)
                {
                    var x = startX + i * (boxW + gap);
                    var filled = i < _inputLength;
                    var active = i == _inputLength;

                    var brush = CreateSolidBrush(errState
                        ? (_light ? Rgb(0xFD, 0xF1, 0xEF) : Rgb(0x2C, 0x18, 0x16))
                        : (_light ? Rgb(0xF7, 0xF8, 0xFA) : Rgb(0x1B, 0x24, 0x2F)));
                    var penColor = errState
                        ? (_light ? Rgb(0xC4, 0x2B, 0x1C) : Rgb(0xFF, 0x8A, 0x80))
                        : active
                            ? (_light ? Rgb(0x0F, 0x6C, 0xBD) : Rgb(0x5A, 0xC8, 0xFF))
                            : (_light ? Rgb(0xD8, 0xDC, 0xE2) : Rgb(0x35, 0x42, 0x52));
                    var pen = CreatePen(0, active || errState ? 2 : 1, penColor);

                    var ob = SelectObject(hdc, brush);
                    var op = SelectObject(hdc, pen);
                    RoundRect(hdc, x, boxY, x + boxW, boxY + boxH, 10, 10);
                    SelectObject(hdc, op);
                    SelectObject(hdc, ob);
                    DeleteObject(pen);
                    DeleteObject(brush);

                    if (filled)
                    {
                        SelectObject(hdc, _fontDigit);
                        SetTextColor(hdc, _light ? Rgb(0x17, 0x18, 0x1A) : Rgb(0xF2, 0xF6, 0xFA));
                        var dr = new Rect { Left = x, Top = boxY, Right = x + boxW, Bottom = boxY + boxH };
                        DrawTextW(hdc, _input[i].ToString(), -1, ref dr, 0x00000001 | 0x00000004 | 0x00000020);
                    }
                }

                // 错误 / 提示
                SelectObject(hdc, _fontBody);
                SetTextColor(hdc, _error.Length > 0 && !_error.StartsWith("验证码错误 3", StringComparison.Ordinal)
                    ? (_light ? Rgb(0xC4, 0x2B, 0x1C) : Rgb(0xFF, 0x8A, 0x80))
                    : (_light ? Rgb(0x6B, 0x70, 0x78) : Rgb(0x9A, 0xA6, 0xB4)));
                var errRect = new Rect { Left = panelX + 52, Top = boxY + boxH + 14, Right = panelX + panelW - 52, Bottom = boxY + boxH + 44 };
                DrawTextW(hdc, _error, -1, ref errRect, 0x00000001 | 0x00000020);

                // 剩余时间进度条：一条细横线慢慢缩短，比纯数字更直观
                var trackW = panelW - 104;
                var trackY = panelY + panelH - 88;
                var trackBrush = CreateSolidBrush(_light ? Rgb(0xEC, 0xEE, 0xF1) : Rgb(0x24, 0x2D, 0x38));
                var trackPen = CreatePen(5 /* PS_NULL */, 0, 0);
                var otb = SelectObject(hdc, trackBrush);
                var otp = SelectObject(hdc, trackPen);
                RoundRect(hdc, panelX + 52, trackY, panelX + 52 + trackW, trackY + 4, 4, 4);
                SelectObject(hdc, otp);

                var remainSec = Math.Max(0, (_deadline - DateTime.UtcNow).TotalSeconds);
                var ratio = _timeout.TotalSeconds <= 0 ? 0 : Math.Clamp(remainSec / _timeout.TotalSeconds, 0, 1);
                var fillW = (int)(trackW * ratio);
                if (fillW > 2)
                {
                    var fillBrush = CreateSolidBrush(errState
                        ? (_light ? Rgb(0xC4, 0x2B, 0x1C) : Rgb(0xFF, 0x8A, 0x80))
                        : (_light ? Rgb(0x0F, 0x6C, 0xBD) : Rgb(0x5A, 0xC8, 0xFF)));
                    var ofb = SelectObject(hdc, fillBrush);
                    RoundRect(hdc, panelX + 52, trackY, panelX + 52 + fillW, trackY + 4, 4, 4);
                    SelectObject(hdc, ofb);
                    DeleteObject(fillBrush);
                }

                SelectObject(hdc, otb);
                DeleteObject(trackPen);
                DeleteObject(trackBrush);

                // 分隔线
                var hairPen = CreatePen(0, 1, _light ? Rgb(0xEC, 0xEE, 0xF1) : Rgb(0x24, 0x2D, 0x38));
                var oldHair = SelectObject(hdc, hairPen);
                MoveToEx(hdc, panelX + 52, panelY + panelH - 66, IntPtr.Zero);
                LineTo(hdc, panelX + panelW - 52, panelY + panelH - 66);
                SelectObject(hdc, oldHair);
                DeleteObject(hairPen);

                // 底部提示
                SelectObject(hdc, _fontHint);
                SetTextColor(hdc, _light ? Rgb(0x8A, 0x90, 0x99) : Rgb(0x6E, 0x7C, 0x8C));
                var remaining = Math.Max(0, (int)(_deadline - DateTime.UtcNow).TotalSeconds);
                var left = remaining >= 60 ? $"{remaining / 60} 分 {remaining % 60} 秒" : $"{remaining} 秒";
                var hint = _desktopActive
                    ? $"这是一次人工确认：Enter 提交　Esc 取消　·　{SilentThreshold.TotalSeconds:0} 秒无操作自动切回桌面"
                    : $"这是一次人工确认：Enter 提交　Esc 取消　·　剩余 {left}　·　最多 {_maxAttempts} 次";
                var hintRect = new Rect { Left = panelX + 52, Top = panelY + panelH - 50, Right = panelX + panelW - 52, Bottom = panelY + panelH - 22 };
                DrawTextW(hdc, hint, -1, ref hintRect, 0x00000001 | 0x00000020);
            }
            finally
            {
                // 全屏画面先在内存位图里画完，再一次性 BitBlt 到屏幕，避免每次按键/倒计时刷新整屏闪烁。
                if (memDc != IntPtr.Zero && memBmp != IntPtr.Zero)
                {
                    BitBlt(realHdc, 0, 0, width, height, memDc, 0, 0, 0x00CC0020 /* SRCCOPY */);
                    if (oldBmp != IntPtr.Zero)
                    {
                        SelectObject(memDc, oldBmp);
                    }
                    DeleteObject(memBmp);
                    DeleteDC(memDc);
                }
                EndPaint(hwnd, ref ps);
            }
        }

        private string SpacedCode()
        {
            var chars = new char[_code.Length * 2 - 1];
            for (var i = 0; i < _code.Length; i++)
            {
                chars[i * 2] = _code[i];
                if (i * 2 + 1 < chars.Length)
                {
                    chars[i * 2 + 1] = ' ';
                }
            }

            return new string(chars);
        }

        private static uint Rgb(byte r, byte g, byte b) => (uint)(r | (g << 8) | (b << 16));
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
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PaintStruct
    {
        public IntPtr hdc;
        public int fErase;
        public Rect rcPaint;
        public int fRestore;
        public int fIncUpdate;
        public int r0;
        public int r1;
        public int r2;
        public int r3;
        public int r4;
        public int r5;
        public int r6;
        public int r7;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktopW(string lpszDesktop, IntPtr lpszDevice, IntPtr pDevmode, int dwFlags, uint dwDesiredAccess, IntPtr lpsa);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetThreadDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SwitchDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassExW(ref WndClassEx lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool UnregisterClassW(string lpClassName, IntPtr hInstance);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowExW(int dwExStyle, string lpClassName, string lpWindowName, int dwStyle,
        int x, int y, int nWidth, int nHeight, IntPtr hWndParent, IntPtr hMenu, IntPtr hInstance, IntPtr lpParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern IntPtr SetFocus(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern IntPtr SetActiveWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);

    [DllImport("user32.dll")]
    private static extern bool AttachThreadInput(uint attach, uint attachTo, bool doAttach);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("user32.dll")]
    private static extern IntPtr SetTimer(IntPtr hWnd, IntPtr nIDEvent, uint uElapse, IntPtr lpTimerFunc);

    [DllImport("user32.dll")]
    private static extern bool KillTimer(IntPtr hWnd, IntPtr uIDEvent);

    [DllImport("user32.dll")]
    private static extern IntPtr BeginPaint(IntPtr hWnd, out PaintStruct lpPaint);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleBitmap(IntPtr hdc, int width, int height);

    [DllImport("gdi32.dll")]
    private static extern bool BitBlt(IntPtr hdcDest, int xDest, int yDest, int width, int height,
        IntPtr hdcSrc, int xSrc, int ySrc, uint rop);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteDC(IntPtr hdc);

    [DllImport("user32.dll")]
    private static extern bool EndPaint(IntPtr hWnd, ref PaintStruct lpPaint);

    [DllImport("user32.dll")]
    private static extern bool InvalidateRect(IntPtr hWnd, IntPtr lpRect, bool bErase);

    [DllImport("user32.dll")]
    private static extern int FillRect(IntPtr hdc, ref Rect lprc, IntPtr hbr);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int DrawTextW(IntPtr hdc, string lpString, int nCount, ref Rect lpRect, uint uFormat);

    [DllImport("gdi32.dll")]
    private static extern int SetBkMode(IntPtr hdc, int mode);

    [DllImport("gdi32.dll")]
    private static extern uint SetTextColor(IntPtr hdc, uint color);

    [DllImport("gdi32.dll")]
    private static extern IntPtr SelectObject(IntPtr hdc, IntPtr h);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateSolidBrush(uint color);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreatePen(int fnPenStyle, int nWidth, uint color);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr ho);

    [DllImport("gdi32.dll")]
    private static extern int RoundRect(IntPtr hdc, int left, int top, int right, int bottom, int width, int height);

    [DllImport("gdi32.dll")]
    private static extern int Ellipse(IntPtr hdc, int left, int top, int right, int bottom);

    [DllImport("gdi32.dll")]
    private static extern bool MoveToEx(IntPtr hdc, int x, int y, IntPtr lpPoint);

    [DllImport("gdi32.dll")]
    private static extern bool LineTo(IntPtr hdc, int x, int y);

    [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFontW(int cHeight, int cWidth, int cEscapement, int cOrientation, int cWeight,
        uint bItalic, uint bUnderline, uint bStrikeOut, uint iCharSet, uint iOutPrecision, uint iClipPrecision,
        uint iQuality, uint iPitchAndFamily, string pszFaceName);

    [DllImport("user32.dll")]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out Msg lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref Msg lpMsg);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DispatchMessageW(ref Msg lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int nExitCode);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string? lpModuleName);

    // ===== 全局输入钩子：把"验证窗口以外的输入"就地吞掉 =====

    private delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWindowsHookExW(int idHook, HookProc lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern IntPtr WindowFromPoint(Point pt);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenDesktopW(string lpszDesktop, uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, System.Text.StringBuilder pvInfo, int nLength, out int lpnLengthNeeded);

    [DllImport("user32.dll")]
    private static extern IntPtr GetAncestor(IntPtr hwnd, uint gaFlags);

    [StructLayout(LayoutKind.Sequential)]
    private struct Point
    {
        public int X;
        public int Y;

        public static implicit operator Point(Msllhookstruct s) => s.pt;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Msllhookstruct
    {
        public Point pt;
        public uint mouseData;
        public uint flags;
        public uint time;
        public IntPtr dwExtraInfo;
    }
}
