using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace WindGird.Wpf;

/// <summary>WPF 窗口液态玻璃/圆角辅助：尽量启用 DWM 圆角与系统背景，并在所有 Windows 上提供半透明层叠兜底。</summary>
public static class GlassWindowHelper
{
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaSystemBackdropType = 38;
    private const int WcaAccentPolicy = 19;
    private const int AccentEnableAcrylicBlurBehind = 4;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    [DllImport("dwmapi.dll")]
    private static extern int DwmExtendFrameIntoClientArea(IntPtr hwnd, ref MARGINS margins);

    [DllImport("user32.dll")]
    private static extern int SetWindowCompositionAttribute(IntPtr hwnd, ref WindowCompositionAttributeData data);

    [StructLayout(LayoutKind.Sequential)]
    private struct MARGINS { public int Left, Right, Top, Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    private struct AccentPolicy
    {
        public int AccentState;
        public int AccentFlags;
        public int GradientColor;
        public int AnimationId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowCompositionAttributeData
    {
        public int Attribute;
        public IntPtr Data;
        public int SizeOfData;
    }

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

                // Windows 10 不支持 DWMWA_SYSTEMBACKDROP_TYPE，使用 Composition Attribute 的
                // 5% 磨砂 Acrylic（ABGR 0x0DFFFFFF / 深色 0x0D2A170F）。
                // AccentFlags=0：不要系统 1px 白边；白边由 XAML 圆角玻璃层自己决定是否绘制。
                var policy = new AccentPolicy
                {
                    AccentState = AccentEnableAcrylicBlurBehind,
                    AccentFlags = 0,
                    GradientColor = unchecked((int)(dark ? 0x0D2A170Fu : 0x0DFFFFFFu)),
                    AnimationId = 0
                };
                var size = Marshal.SizeOf<AccentPolicy>();
                var ptr = Marshal.AllocHGlobal(size);
                try
                {
                    Marshal.StructureToPtr(policy, ptr, false);
                    var data = new WindowCompositionAttributeData
                    {
                        Attribute = WcaAccentPolicy,
                        Data = ptr,
                        SizeOfData = size
                    };
                    SetWindowCompositionAttribute(hwnd, ref data);
                }
                finally
                {
                    Marshal.FreeHGlobal(ptr);
                }

                // AllowsTransparency=True 的分层窗口本身没有系统非客户区，再调用 DWM 扩展边框
                // 会在 Windows 10 上叠加一圈 1px 白色外框。只对非分层窗口启用 DWM 背景。
                if (!window.AllowsTransparency && window.WindowStyle != WindowStyle.None)
                {
                    var m = new MARGINS { Left = -1, Right = -1, Top = -1, Bottom = -1 };
                    DwmExtendFrameIntoClientArea(hwnd, ref m);
                }
            }
            catch
            {
                // 老系统没有 DWM 属性时，依赖 XAML 的 5% 半透明层继续提供玻璃观感
            }
        };
    }
}