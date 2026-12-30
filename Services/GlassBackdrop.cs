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
    private bool _dark;
    private bool _usingLegacy;
    private IntPtr _hwnd;
    private float _appliedFrost = -1f;

    private GlassBackdrop(Window window)
    {
        _window = window;
    }

    /// <summary>程序窗口背景色：透明度由设置页“背景透明度”滑块决定（默认 75%）。</summary>
    public static Color SurfaceColor(bool dark, double? opacityPercent = null)
    {
        var percent = Math.Clamp(opacityPercent ?? AppSettings.Current.BackgroundOpacity, 0, 100);
        var alpha = (byte)Math.Round(255 * percent / 100.0);
        return dark ? Color.FromArgb(alpha, 15, 23, 42) : Color.FromArgb(alpha, 255, 255, 255);
    }
    public static GlassBackdrop Apply(Window window, bool dark)
    {
        var backdrop = new GlassBackdrop(window);
        backdrop.Attach(dark);
        return backdrop;
    }

    /// <summary>磨砂为 0 时仍保留系统 Acrylic 背景，只把着色/亮度压到接近透明。</summary>
    private static float EffectiveFrost(float frost) => Math.Max(0.001f, frost);

    private void Attach(bool dark)
    {
        _dark = dark;
        try { _hwnd = WindowNative.GetWindowHandle(_window); } catch { _hwnd = IntPtr.Zero; }
        var frost = GlassTheme.FrostOpacity;
        // 无论磨砂滑块是否为 0 都必须挂上系统背景：否则窗口退回不透明默认底色，
        // XAML 的半透明白色表面叠上去就是一片纯白，液态玻璃会完全消失。
        var systemFrost = EffectiveFrost(frost);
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
                    TintOpacity = systemFrost,
                    LuminosityOpacity = systemFrost,
                    FallbackColor = Color.FromArgb(220, 248, 250, 252)
                };
                _controller.AddSystemBackdropTarget(_window.As<ICompositionSupportsSystemBackdrop>());
                _controller.SetSystemBackdropConfiguration(_configuration);
                _appliedFrost = systemFrost;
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
            ApplyLegacyAcrylic(_hwnd, dark);
            _usingLegacy = true;
        }
        catch
        {
            // 系统既不支持合成器 Acrylic 也不支持 Win10 Composition Attribute 时，
            // 仍保留 XAML 的 5% 半透明玻璃层与高光，不影响功能。
        }
    }

    /// <summary>设置页拖动“磨砂程度”时实时更新系统 Acrylic 的着色/亮度不透明度。</summary>
    public void UpdateFrost()
    {
        var frost = EffectiveFrost(GlassTheme.FrostOpacity);
        // 旧一体机的核显上，连续向 DWM 写入 Acrylic 参数会触发整窗反复重合成而卡死。
        // 只有磨砂值真正发生变化且差值超过半个百分点时才提交给系统，并配合设置页的防抖使用。
        if (_appliedFrost >= 0 && Math.Abs(frost - _appliedFrost) < 0.004f)
        {
            return;
        }
        try
        {
            if (_controller is not null)
            {
                _appliedFrost = frost;
                _controller.TintOpacity = frost;
                _controller.LuminosityOpacity = frost;
                return;
            }
            if (_usingLegacy && _hwnd != IntPtr.Zero)
            {
                _appliedFrost = frost;
                ApplyLegacyAcrylic(_hwnd, _dark);
            }
        }
        catch
        {
            // 忽略
        }
    }

    public static bool ApplyLegacyAcrylic(IntPtr hwnd, bool dark)
    {
        if (hwnd == IntPtr.Zero)
        {
            return false;
        }

        var a = (byte)Math.Clamp(Math.Round(EffectiveFrost(GlassTheme.FrostOpacity) * 255), 1, 120);
        var policy = new AccentPolicy
        {
            AccentState = AccentEnableAcrylicBlurBehind,
            // 0：只保留低透明度 Acrylic 磨砂，不绘制系统 1px 方框（AccentFlags=2 会在窗口四周画白边）。
            AccentFlags = 0,
            GradientColor = unchecked((int)(((uint)a << 24) | (dark ? 0x002A170Fu : 0x00FFFFFFu))),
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
        _usingLegacy = false;
        _appliedFrost = -1f;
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
