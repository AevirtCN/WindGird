using System.Runtime.InteropServices;
using Microsoft.UI.Composition;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Xaml;
using Windows.UI;
using WinRT;
using WinRT.Interop;

namespace WindGird.UI.Services;

/// <summary>
/// V1.2.2 液态玻璃背景：真实模糊由系统合成器完成（不是把白色画刷调成半透明）。
/// 系统 Acrylic 只负责提供桌面模糊与极低 5% 磨砂底；
/// 窗口的 80% 不透明底色由 XAML 的 GlassSurfaceBrush 叠加（见 App.xaml / MainWindow）。
/// Windows 10 走 SetWindowCompositionAttribute 兜底，Windows 11 22H2+ 走 DesktopAcrylicController。
/// </summary>
public sealed class GlassBackdrop : IDisposable
{
    // 13 / 255 ≈ 5.1%：系统模糊层上的极低磨砂底，最终不透明度由 XAML 的 80% 表面层决定。
    public const float FrostOpacity = 0.05f;
    // 204 / 255 = 80%：程序背景不透明度（用户要求 75%~85%）。
    public const byte SurfaceAlpha = 204;
    private const uint LightFrostAbgr = 0x0DFFFFFF;
    private const uint DarkFrostAbgr = 0x0D2A170F;

    private const int WcaAccentPolicy = 19;
    private const int AccentEnableAcrylicBlurBehind = 4;

    private readonly Window _window;
    private DesktopAcrylicController? _controller;
    private SystemBackdropConfiguration? _configuration;

    private GlassBackdrop(Window window)
    {
        _window = window;
    }

    /// <summary>程序窗口的 80% 不透明背景色（浅色白玻璃 / 深色蓝黑玻璃）。</summary>
    public static Color SurfaceColor(bool dark) =>
        dark ? Color.FromArgb(SurfaceAlpha, 15, 23, 42) : Color.FromArgb(SurfaceAlpha, 255, 255, 255);
    public static GlassBackdrop Apply(Window window, bool dark)
    {
        var backdrop = new GlassBackdrop(window);
        backdrop.Attach(dark);
        return backdrop;
    }

    private void Attach(bool dark)
    {
        try
        {
            if (DesktopAcrylicController.IsSupported())
            {
                _configuration = new SystemBackdropConfiguration
                {
                    IsInputActive = true,
                    Theme = dark ? SystemBackdropTheme.Dark : SystemBackdropTheme.Light
                };
                _controller = new DesktopAcrylicController
                {
                    TintColor = dark ? Color.FromArgb(255, 15, 23, 42) : Windows.UI.Color.FromArgb(255, 255, 255, 255),
                    TintOpacity = FrostOpacity,
                    LuminosityOpacity = FrostOpacity,
                    FallbackColor = Color.FromArgb(220, 248, 250, 252)
                };
                _controller.AddSystemBackdropTarget(_window.As<ICompositionSupportsSystemBackdrop>());
                _controller.SetSystemBackdropConfiguration(_configuration);
                return;
            }
        }
        catch
        {
            try { _controller?.Dispose(); } catch { }
            _controller = null;
            _configuration = null;
        }

        try
        {
            var hwnd = WindowNative.GetWindowHandle(_window);
            ApplyLegacyAcrylic(hwnd, dark);
        }
        catch
        {
            // 系统既不支持合成器 Acrylic 也不支持 Win10 Composition Attribute 时，
            // 仍保留 XAML 的 5% 半透明玻璃层与高光，不影响功能。
        }
    }

    public static bool ApplyLegacyAcrylic(IntPtr hwnd, bool dark)
    {
        if (hwnd == IntPtr.Zero)
        {
            return false;
        }

        var policy = new AccentPolicy
        {
            AccentState = AccentEnableAcrylicBlurBehind,
            // 0：只保留 5% Acrylic 磨砂，不绘制系统 1px 方框（AccentFlags=2 会在窗口四周画白边）。
            AccentFlags = 0,
            GradientColor = unchecked((int)(dark ? DarkFrostAbgr : LightFrostAbgr)),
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
            return SetWindowCompositionAttribute(hwnd, ref data) != 0;
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    public void Dispose()
    {
        try { _controller?.Dispose(); } catch { }
        _controller = null;
        _configuration = null;
    }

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

    [DllImport("user32.dll")]
    private static extern int SetWindowCompositionAttribute(IntPtr hwnd, ref WindowCompositionAttributeData data);
}
