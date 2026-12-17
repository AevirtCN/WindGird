using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace WindGird.Wpf;

/// <summary>WPF 窗口液态玻璃/圆角辅助：尽量启用 DWM 圆角与系统背景，并在所有 Windows 上提供半透明层叠兜底。</summary>
public static class GlassWindowHelper
{
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaSystemBackdropType = 38;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    [DllImport("dwmapi.dll")]
    private static extern int DwmExtendFrameIntoClientArea(IntPtr hwnd, ref MARGINS margins);

    [StructLayout(LayoutKind.Sequential)]
    private struct MARGINS { public int Left, Right, Top, Bottom; }

    public static void Apply(Window window, bool dark = false)
    {
        window.SourceInitialized += (_, _) =>
        {
            try
            {
                var hwnd = new WindowInteropHelper(window).Handle;
                var round = 2; // DWMWCP_ROUND
                DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref round, sizeof(int));
                var backdrop = 4; // DWMSBT_TRANSIENTWINDOW (Acrylic)
                DwmSetWindowAttribute(hwnd, DwmwaSystemBackdropType, ref backdrop, sizeof(int));
                var m = new MARGINS { Left = -1, Right = -1, Top = -1, Bottom = -1 };
                DwmExtendFrameIntoClientArea(hwnd, ref m);
            }
            catch
            {
                // 老系统没有 DWM 属性时，依赖 XAML 的半透明渐变继续提供玻璃观感
            }
        };
    }
}