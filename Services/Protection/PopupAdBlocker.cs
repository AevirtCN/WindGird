using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using WindGird.UI.Services.MindUp;

namespace WindGird.UI.Services.Protection;

/// <summary>
/// 强力弹窗广告拦截器（27H2）。
/// 通过 Win32 SetWinEventHook 监听新出现的顶层窗口，按窗口标题关键词、广告进程名、
/// 弹窗样式（置顶/无标题栏/工具窗/小尺寸）以及 MindUp 学到的广告特征综合评分，
/// 命中即发送关闭消息；重复复活的广告进程会被强制结束。系统关键进程、WindGird 自身和常见浏览器主窗口不会被误杀。
/// </summary>
public sealed class PopupAdBlocker
{
    public static PopupAdBlocker Instance { get; } = new();

    private const uint EVENT_OBJECT_CREATE = 0x8000;
    private const uint EVENT_OBJECT_SHOW = 0x8002;
    private const uint WINEVENT_OUTOFCONTEXT = 0x0000;
    private const uint WINEVENT_SKIPOWNPROCESS = 0x0002;
    private const uint WM_CLOSE = 0x0010;
    private const uint WM_SYSCOMMAND = 0x0112;
    private const int SC_CLOSE = 0xF060;
    private const uint WM_QUIT = 0x0012;
    private const int GWL_STYLE = -16;
    private const int GWL_EXSTYLE = -20;
    private const long WS_POPUP = 0x80000000L;
    private const long WS_CAPTION = 0x00C00000L;
    private const long WS_THICKFRAME = 0x00040000L;
    private const long WS_EX_TOPMOST = 0x00000008L;
    private const long WS_EX_TOOLWINDOW = 0x00000080L;
    private const long WS_EX_NOACTIVATE = 0x08000000L;

    private delegate void WinEventDelegate(IntPtr hWinEventHook, uint eventType, IntPtr hwnd,
        int idObject, int idChild, uint dwEventThread, uint dwmsEventTime);

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    private WinEventDelegate? _hookProc;
    private IntPtr _hook = IntPtr.Zero;
    private Thread? _thread;
    private uint _threadId;
    private volatile bool _running;
    private long _blockedCount;
    private string _lastBlocked = "（暂无拦截记录）";
    private DateTimeOffset _lastBlockedAt;
    private readonly ConcurrentDictionary<IntPtr, long> _recent = new();
    private readonly ConcurrentDictionary<uint, (int Count, long At)> _reopenCount = new();

    public bool IsRunning => _running;
    public long BlockedCount => Interlocked.Read(ref _blockedCount);
    public string LastBlockedText => _lastBlocked;
    public DateTimeOffset LastBlockedAt => _lastBlockedAt;
    public event Action? Blocked;

    public string StatusText => _running
        ? $"运行中 · 已拦截 {BlockedCount} 个广告弹窗 · 最近：{_lastBlocked}"
        : "未运行";

    public void Start()
    {
        if (!AppSettings.Current.PopupAdBlockEnabled)
        {
            return;
        }

        lock (this)
        {
            if (_running)
            {
                return;
            }

            _running = true;
            _thread = new Thread(HookThread)
            {
                IsBackground = true,
                Name = "WindGird.PopupAdBlocker"
            };
            _thread.Start();
        }
    }

    public void Stop()
    {
        lock (this)
        {
            if (!_running)
            {
                return;
            }

            _running = false;
            var tid = _threadId;
            if (tid != 0)
            {
                try { PostThreadMessage(tid, WM_QUIT, IntPtr.Zero, IntPtr.Zero); } catch { }
            }
            _thread = null;
        }
    }

    /// <summary>设置页保存后立即按开关启停。</summary>
    public void ApplyEnabled(bool enabled)
    {
        if (enabled) Start();
        else Stop();
    }

    public void ResetStats()
    {
        Interlocked.Exchange(ref _blockedCount, 0);
        _lastBlocked = "（暂无拦截记录）";
        _lastBlockedAt = default;
    }

    private void HookThread()
    {
        _threadId = GetCurrentThreadId();
        if (!_running)
        {
            return;
        }

        // 使用轻量轮询枚举顶层窗口：不依赖 WinEvent 消息泵，任何桌面会话下都能稳定工作。
        try
        {
            while (_running)
            {
                try
                {
                    EnumWindows((hwnd, lparam) =>
                    {
                        if (_running && hwnd != IntPtr.Zero && IsWindow(hwnd) && IsWindowVisible(hwnd) && !IsIconic(hwnd))
                        {
                            ScheduleEvaluate(hwnd, 0);
                        }
                        return true;
                    }, IntPtr.Zero);
                }
                catch { }

                try { Thread.Sleep(180); } catch { }
            }
        }
        catch { }

        _threadId = 0;
    }

    private void ScheduleEvaluate(IntPtr hwnd, int delayMs)
    {
        var now = Environment.TickCount64;
        if (_recent.TryGetValue(hwnd, out var last) && now - last < 2500)
        {
            return;
        }
        _recent[hwnd] = now;
        if (_recent.Count > 1200)
        {
            foreach (var kv in _recent)
            {
                if (now - kv.Value > 30000) _recent.TryRemove(kv.Key, out _);
            }
        }

        _ = Task.Run(async () =>
        {
            if (delayMs > 0)
            {
                await Task.Delay(delayMs).ConfigureAwait(false);
            }
            TryEvaluateAndBlock(hwnd);
        });
    }

    private void OnWinEvent(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild,
        uint dwEventThread, uint dwmsEventTime)
    {
        if (!_running || hwnd == IntPtr.Zero || idObject != 0 || idChild != 0)
        {
            return;
        }

        if (eventType != EVENT_OBJECT_CREATE && eventType != EVENT_OBJECT_SHOW)
        {
            return;
        }

        ScheduleEvaluate(hwnd, 90);
    }

    private void TryEvaluateAndBlock(IntPtr hwnd)
    {
        if (!_running || hwnd == IntPtr.Zero || !IsWindow(hwnd) || !IsWindowVisible(hwnd) || IsIconic(hwnd))
        {
            return;
        }

        var pid = 0u;
        GetWindowThreadProcessId(hwnd, out pid);
        if (pid == 0 || pid == (uint)Environment.ProcessId)
        {
            return;
        }

        Process? proc = null;
        try
        {
            proc = Process.GetProcessById((int)pid);
        }
        catch
        {
            return;
        }

        using (proc)
        {
            var processName = proc.ProcessName ?? string.Empty;
            if (IsAllowedProcess(processName))
            {
                return;
            }

            var cls = GetClass(hwnd);
            if (IsIgnoredClass(cls))
            {
                return;
            }

            var title = GetTitle(hwnd);
            var style = GetWindowLongPtr(hwnd, GWL_STYLE).ToInt64();
            var exStyle = GetWindowLongPtr(hwnd, GWL_EXSTYLE).ToInt64();
            GetWindowRect(hwnd, out var rect);
            var w = rect.Right - rect.Left;
            var h = rect.Bottom - rect.Top;
            if (w <= 0 || h <= 0 || w < 40 || h < 20)
            {
                return;
            }

            if (GetWindow(hwnd, 4 /* GW_OWNER */) != IntPtr.Zero && w < 80 && h < 80)
            {
                return; // 小尺寸附属提示窗，避免误伤托盘气泡/提示
            }

            var score = ScoreWindow(processName, title, cls, style, exStyle, w, h);
            if (score < 55)
            {
                return;
            }

            // 标准对话框（#32770）只有命中明确广告词/广告进程时才处理
            if (string.Equals(cls, "#32770", StringComparison.OrdinalIgnoreCase) &&
                score < 70 && !HasStrongAdKeyword(title) && !IsAdProcessName(processName))
            {
                return;
            }

            var highConfidence = score >= 80 || HasStrongAdKeyword(title) || IsAdProcessName(processName);
            if (!ClosePopup(hwnd, pid, processName, title, score, highConfidence))
            {
                return;
            }

            Interlocked.Increment(ref _blockedCount);
            _lastBlocked = $"{processName} · {Truncate(title, 42)} · 评分 {score}";
            _lastBlockedAt = DateTimeOffset.Now;
            try
            {
                AuditLog.Write("popup", $"blocked {processName}", true,
                    $"title={title} class={cls} score={score} pid={pid}");
            }
            catch { }

            try
            {
                MindUpService.Instance.RecordPopupBlocked(processName, title);
            }
            catch { }

            try { Blocked?.Invoke(); } catch { }
        }
    }

    private bool ClosePopup(IntPtr hwnd, uint pid, string processName, string title, int score, bool highConfidence)
    {
        try
        {
            PostMessage(hwnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
            Thread.Sleep(70);
            if (IsWindow(hwnd) && IsWindowVisible(hwnd))
            {
                PostMessage(hwnd, WM_SYSCOMMAND, (IntPtr)SC_CLOSE, IntPtr.Zero);
            }

            Thread.Sleep(120);
            if (IsWindow(hwnd) && IsWindowVisible(hwnd))
            {
                // 反复关掉又活过来的广告进程：记录复活次数，短时间多次出现则直接结束进程。
                var now = Environment.TickCount64;
                var entry = _reopenCount.AddOrUpdate(pid,
                    _ => (1, now),
                    (_, old) => now - old.At < 60000 ? (old.Count + 1, now) : (1, now));
                if (entry.Count >= 3 && highConfidence && !IsAllowedProcess(processName))
                {
                    try
                    {
                        using var proc = Process.GetProcessById((int)pid);
                        proc.Kill();
                        AuditLog.Write("popup", $"kill-reopen {processName}", true,
                            $"title={title} score={score} pid={pid} count={entry.Count}");
                    }
                    catch { }
                }
            }
            else
            {
                _reopenCount.TryRemove(pid, out _);
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static int ScoreWindow(string processName, string title, string cls, long style, long exStyle, int w, int h)
    {
        var score = 0;
        var strongKeyword = HasStrongAdKeyword(title);
        var adProcess = IsAdProcessName(processName);
        var callToAction = title.Length is > 0 and <= 80 && HasCallToAction(title);
        var learnedBonus = 0;
        try
        {
            learnedBonus = MindUpService.Instance.PopupLearnedBonus(processName, title);
        }
        catch { }

        if (strongKeyword)
        {
            score += 70;
        }

        if (adProcess)
        {
            score += 80;
        }

        var isPopup = (style & WS_POPUP) != 0;
        var noCaption = (style & WS_CAPTION) != WS_CAPTION;
        var toolWindow = (exStyle & WS_EX_TOOLWINDOW) != 0;
        var topmost = (exStyle & WS_EX_TOPMOST) != 0;
        var noActivate = (exStyle & WS_EX_NOACTIVATE) != 0;

        if (isPopup && noCaption) score += 18;
        if (toolWindow) score += 12;
        if (topmost) score += 12;
        if (noActivate) score += 10;
        if (w <= 700 && h <= 500) score += 10;
        if ((style & WS_THICKFRAME) == 0 && isPopup) score += 5;

        if (callToAction)
        {
            score += 12;
        }

        score += learnedBonus;

        // 只有弹窗样式、没有广告词/广告进程/CTA/历史学习特征的普通小窗（可能是应用通知），不拦截。
        if (!strongKeyword && !adProcess && !callToAction && learnedBonus < 8)
        {
            return Math.Min(score, 40);
        }

        // 浏览器主窗口不因普通标题或学习加分被整体关闭，只有明确广告词才处理
        if (IsBrowserProcess(processName) && !strongKeyword)
        {
            return Math.Min(score, 20);
        }

        return score;
    }

    private static readonly string[] StrongAdTitleKeywords =
    {
        "广告", "推广", "赞助", "优惠券", "领券", "秒杀", "抢购", "抽奖", "红包", "中奖", "大奖",
        "限时特惠", "限时优惠", "立即领取", "免费领取", "免费下载", "点击领取", "点击查看", "点击下载",
        "福利", "返利", "返现", "赚钱", "兼职", "引流", "加微信", "加群", "猜你喜欢", "精彩推荐",
        "热门推荐", "今日推荐", "开屏广告", "弹窗广告", "去广告", "惊喜红包", "新手礼包", "专属福利",
        "充值优惠", "低至", "0元购", "一元购", "网赚", "博彩", "彩票", "赌场", "色情", "裸聊",
        "advertisement", "sponsored", "promotion", "promo offer", "coupon", "free gift", "click here",
        "limited time", "you won", "win prize", "hot deal", "special offer", "popup ad", "download now"
    };

    private static bool HasStrongAdKeyword(string title)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            return false;
        }

        var t = title.ToLowerInvariant();
        foreach (var k in StrongAdTitleKeywords)
        {
            if (t.Contains(k, StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    private static bool HasCallToAction(string title)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            return false;
        }

        var t = title.ToLowerInvariant();
        string[] words = { "立即", "马上", "点击", "领取", "免费", "下载", "安装", "抢", "限时", "今日", "现在", "click", "free", "now", "download", "claim" };
        return words.Any(w => t.Contains(w, StringComparison.Ordinal));
    }

    private static readonly string[] AdProcessTokens =
    {
        "adpopup", "popupad", "popupads", "adhelper", "adservice", "adserver", "adware",
        "pushads", "pushad", "mobads", "adcloud", "adstat", "advert", "popuphlp", "popupplus",
        "minipop", "tinyad", "neoad", "sponsor", "promohelper", "clickad", "adpush", "adnotify"
    };

    private static bool IsAdProcessName(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        var p = processName.ToLowerInvariant();
        return AdProcessTokens.Any(t => p.Contains(t, StringComparison.Ordinal));
    }

    private static readonly HashSet<string> AllowedProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer", "dwm", "sihost", "taskhostw", "ctfmon", "runtimebroker", "shellexperiencehost",
        "startmenuexperiencehost", "searchhost", "searchapp", "textinputhost", "applicationframehost",
        "systemsettings", "lockapp", "logonui", "securityhealthsystray", "securityhealthservice",
        "windgird", "windgirdsetup", "windgirdplussetup", "consent", "taskmgr", "msiexec",
        "wusa", "trustedinstaller", "spoolsv", "searchindexer", "audiodg", "fontdrvhost",
        "csrss", "wininit", "winlogon", "services", "lsass", "smss", "svchost", "userinit",
        "shellhost", "desktopwindowxamlsource", "inputapp", "widgets", "widgetservice",
        "video.ui", "music.ui", "microsoft.photos", "screensketch", "snipaste", "classisland"
    };

    private static bool IsAllowedProcess(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return true;
        }
        return AllowedProcesses.Contains(processName);
    }

    private static bool IsBrowserProcess(string processName)
    {
        var p = (processName ?? string.Empty).ToLowerInvariant();
        return p is "msedge" or "chrome" or "firefox" or "brave" or "opera" or "360se" or "360chrome" or "qqbrowser";
    }

    private static readonly HashSet<string> IgnoredClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd", "#32768", "tooltips_class32",
        "MSCTFIME UI", "IME", "GDI+ Hook Window Class", "Windows.UI.Core.CoreWindow",
        "ApplicationFrameWindow", "ForegroundStaging", "MultitaskingViewFrame", "TaskListThumbnailWnd",
        "NarratorHelperWindow", "CLIPBOARDOWNER", "Win32MessageBoxHiddenWindow", "MediaTray",
        "Base_PowerNotificationWnd", "SystemTray_Main", "Xaml_WindowedPopupClass", "WinUIDesktopWin32WindowClass"
    };

    private static bool IsIgnoredClass(string cls) =>
        !string.IsNullOrEmpty(cls) && IgnoredClasses.Contains(cls);

    private static string GetTitle(IntPtr hwnd)
    {
        try
        {
            var sb = new StringBuilder(512);
            GetWindowText(hwnd, sb, sb.Capacity);
            return sb.ToString();
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string GetClass(IntPtr hwnd)
    {
        try
        {
            var sb = new StringBuilder(256);
            GetClassName(hwnd, sb, sb.Capacity);
            return sb.ToString();
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string Truncate(string text, int max)
    {
        if (string.IsNullOrEmpty(text)) return "（无标题）";
        return text.Length <= max ? text : text[..max] + "…";
    }

    // ================= Win32 =================

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left, Top, Right, Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int ptX;
        public int ptY;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr hmod,
        WinEventDelegate pfn, uint idProcess, uint idThread, uint flags);

    [DllImport("user32.dll")]
    private static extern bool UnhookWinEvent(IntPtr hWinEventHook);

    [DllImport("user32.dll")]
    private static extern bool GetMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern bool PostThreadMessage(uint idThread, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool IsWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern IntPtr GetWindowLongPtr(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();
}
