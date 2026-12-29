using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Graphics;
using WinRT.Interop;

namespace WindGird.UI.Services.Wpf;

/// <summary>无边框 WinUI 窗口的公共处理：去样式、圆角裁剪、DPI 缩放与定位。</summary>
public static class WindowChrome
{
    public const int GwlStyle = -16;
    public const int GwlExStyle = -20;
    public const long WsBorder = 0x00800000L;
    public const long WsDlgFrame = 0x00400000L;
    public const long WsCaption = 0x00C00000L;
    public const long WsThickFrame = 0x00040000L;
    public const long WsSysMenu = 0x00080000L;
    public const long WsExDlgModalFrame = 0x00000001L;
    public const long WsExWindowEdge = 0x00000100L;
    public const long WsExClientEdge = 0x00000200L;
    public const long WsExStaticEdge = 0x00020000L;
    public const long WsExToolWindow = 0x00000080L;
    public const long WsExNoActivate = 0x08000000L;
    public const uint SwpNoMove = 0x0002;
    public const uint SwpNoSize = 0x0001;
    public const uint SwpNoZOrder = 0x0004;
    public const uint SwpNoActivate = 0x0010;
    public const uint SwpFrameChanged = 0x0020;
    public const int SwShowNoActivate = 4;

    public static double GetScale(Window window)
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(window);
            if (hwnd != IntPtr.Zero)
            {
                var dpi = GetDpiForWindow(hwnd);
                if (dpi >= 48) return dpi / 96.0;
            }
        }
        catch
        {
            // 忽略，按 100% 缩放处理
        }
        return 1.0;
    }

    /// <summary>Windows 11 支持 DWM 抗锯齿圆角，不再需要用二值 Region 硬裁窗口。</summary>
    public static bool SupportsDwmRounding =>
        Environment.OSVersion.Version.Major >= 10 && Environment.OSVersion.Version.Build >= 22000;

    public static void MakeBorderless(Window window, bool noActivate = true, int cornerPreference = 1)
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(window);
            if (hwnd == IntPtr.Zero) return;

            var style = GetWindowLongPtr(hwnd, GwlStyle).ToInt64();
            style &= ~(WsBorder | WsDlgFrame | WsCaption | WsThickFrame | WsSysMenu);
            SetWindowLongPtr(hwnd, GwlStyle, new IntPtr(style));

            var ex = GetWindowLongPtr(hwnd, GwlExStyle).ToInt64();
            ex |= WsExToolWindow;
            if (noActivate) ex |= WsExNoActivate;
            ex &= ~(WsExDlgModalFrame | WsExWindowEdge | WsExClientEdge | WsExStaticEdge);
            SetWindowLongPtr(hwnd, GwlExStyle, new IntPtr(ex));

            SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0,
                SwpNoMove | SwpNoSize | SwpNoZOrder | SwpNoActivate | SwpFrameChanged);
            try
            {
                var corner = cornerPreference; // 1 = DWMWCP_DONOTROUND, 2 = DWMWCP_ROUND（抗锯齿）
                DwmSetWindowAttribute(hwnd, 33, ref corner, sizeof(int));
                var none = unchecked((int)0xFFFFFFFE); // DWMWA_COLOR_NONE
                DwmSetWindowAttribute(hwnd, 34, ref none, sizeof(int));
            }
            catch
            {
                // Windows 10 无这些 DWM 属性
            }
        }
        catch
        {
            // 忽略
        }
    }

    public static void SetRoundedRegion(Window window, int widthPx, int heightPx, int radiusPx)
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(window);
            if (hwnd == IntPtr.Zero) return;
            var r = Math.Max(1, radiusPx);
            var region = CreateRoundRectRgn(0, 0, Math.Max(1, widthPx) + 1, Math.Max(1, heightPx) + 1, r * 2, r * 2);
            if (region != IntPtr.Zero)
            {
                SetWindowRgn(hwnd, region, true);
            }
        }
        catch
        {
            // 忽略
        }
    }

    public static void SetBounds(Window window, RectInt32 bounds, int radiusPx, bool updateRegion = true)
    {
        try
        {
            window.AppWindow.MoveAndResize(bounds);
            if (updateRegion)
            {
                SetRoundedRegion(window, bounds.Width, bounds.Height, radiusPx);
            }
        }
        catch
        {
            // 忽略
        }
    }

    public static RectInt32 WorkArea(Window window)
    {
        try
        {
            return DisplayArea.GetFromWindowId(window.AppWindow.Id, DisplayAreaFallback.Primary).WorkArea;
        }
        catch
        {
            return new RectInt32(0, 0, 1920, 1080);
        }
    }

    public static void ShowNoActivate(Window window, bool alreadyShown)
    {
        try
        {
            if (!alreadyShown) window.AppWindow.Show();
            var hwnd = WindowNative.GetWindowHandle(window);
            if (hwnd != IntPtr.Zero)
            {
                ShowWindow(hwnd, SwShowNoActivate);
            }
        }
        catch
        {
            // 忽略
        }
    }

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateRoundRectRgn(int left, int top, int right, int bottom, int widthEllipse, int heightEllipse);

    [DllImport("user32.dll")]
    private static extern int SetWindowRgn(IntPtr hwnd, IntPtr hRgn, bool redraw);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtr")]
    private static extern IntPtr GetWindowLongPtr(IntPtr hwnd, int index);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtr")]
    private static extern IntPtr SetWindowLongPtr(IntPtr hwnd, int index, IntPtr value);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hwnd, int command);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hwnd, IntPtr insertAfter,
        int x, int y, int cx, int cy, uint flags);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
}