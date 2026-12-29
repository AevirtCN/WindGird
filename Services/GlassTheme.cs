using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using System.Runtime.CompilerServices;

namespace WindGird.UI.Services;

/// <summary>
/// 可调节的液态玻璃外观参数：背景透明度、磨砂程度、玻璃透明程度、玻璃圆角与其他圆角。
/// 拖动设置页滑块时实时改写全局画刷/圆角资源，并通知各窗口刷新系统 Acrylic 磨砂强度。
/// </summary>
public static class GlassTheme
{
    public static event Action? Changed;

    /// <summary>
    /// 仅磨砂强度发生变化时触发。旧机器上系统 Acrylic 的每次写入都会触发 DWM 重新合成，
    /// 因此与背景/圆角/玻璃透明度分离，设置页可以单独做低频率刷新，避免整棵可视树重排。
    /// </summary>
    public static event Action? FrostChanged;

    public static double BackgroundOpacity => Clamp(AppSettings.Current.BackgroundOpacity, 0, 100);
    public static double FrostIntensity => Clamp(AppSettings.Current.FrostIntensity, 0, 100);
    public static double GlassOpacity => Clamp(AppSettings.Current.GlassOpacity, 0, 100);
    public static double GlassCornerRadius => Clamp(AppSettings.Current.GlassCornerRadius, 0, 32);
    public static double OtherCornerRadius => Clamp(AppSettings.Current.OtherCornerRadius, 0, 32);

    /// <summary>磨砂强度（0~100）映射到系统 Acrylic 着色/亮度不透明度：0~0.30。</summary>
    public static float FrostOpacity => (float)(Clamp(AppSettings.Current.FrostIntensity, 0, 100) / 100.0 * 0.30);

    public static void Apply()
    {
        try
        {
            var res = Application.Current?.Resources;
            if (res is not null)
            {
                var factor = GlassOpacity / 100.0;

                // 玻璃表面（卡片/面板）保持“低白度磨砂”，随滑块从全透明到更明显的白玻璃。
                SetBrushColor(res, "GlassCardBrush", (byte)Math.Round(255 * 0.12 * factor));
                SetBrushColor(res, "GlassCardStrongBrush", (byte)Math.Round(255 * 0.18 * factor));
                SetBrushColor(res, "GlassControlBrush", (byte)Math.Max(1, Math.Round(255 * 0.03 * factor)));
                SetBrushColor(res, "GlassStrokeBrush", (byte)Math.Max(0, Math.Round(255 * 0.08 * factor)));

                var glassRadius = new CornerRadius(GlassCornerRadius);
                var otherRadius = new CornerRadius(OtherCornerRadius);
                res["GlassCardCornerRadius"] = glassRadius;
                res["OtherCornerRadius"] = otherRadius;
                // WinUI 自带的控件圆角资源跟随“其他圆角”
                res["ControlCornerRadius"] = otherRadius;
                res["OverlayCornerRadius"] = otherRadius;
            }
        }
        catch
        {
            // 资源刷新失败不影响功能
        }

        try { Changed?.Invoke(); } catch { }
    }

    /// <summary>只刷新系统磨砂强度，不重写资源、不遍历可视树。</summary>
    public static void ApplyFrost()
    {
        try { FrostChanged?.Invoke(); } catch { }
    }

    private static void SetBrushColor(ResourceDictionary res, string key, byte alpha)
    {
        if (res.TryGetValue(key, out var value) && value is SolidColorBrush brush)
        {
            brush.Color = Windows.UI.Color.FromArgb(alpha, 255, 255, 255);
        }
    }

    private static double Clamp(double v, double min, double max) =>
        double.IsNaN(v) ? min : Math.Clamp(v, min, max);

    /// <summary>把某条圆角限制在“其他圆角”设置与本身上限之间，用于通知卡片等小部件。</summary>
    public static double Other(double max) => Math.Min(OtherCornerRadius, max);

    private sealed class CornerRole
    {
        public bool Classified;
        public bool IsGlassCard;
    }

    private static readonly ConditionalWeakTable<FrameworkElement, CornerRole> Roles = new();

    /// <summary>
    /// 遍历已加载的可视树，把“玻璃圆角”应用到 GlassCardBrush 卡片/面板，把“其他圆角”应用到按钮控件和其他圆角容器。
    /// 首次遇到元素时记住它的角色，之后拖动滑块即使圆角变成 0 也能继续跟随。
    /// </summary>
    public static void ApplyToTree(DependencyObject? root)
    {
        if (root is null)
        {
            return;
        }

        try
        {
            ApplyOne(root);
            var count = VisualTreeHelper.GetChildrenCount(root);
            for (var i = 0; i < count; i++)
            {
                ApplyToTree(VisualTreeHelper.GetChild(root, i));
            }
        }
        catch
        {
            // 忽略未加载完成的节点
        }
    }

    private static void ApplyOne(DependencyObject node)
    {
        if (node is not FrameworkElement fe)
        {
            return;
        }

        if (fe is Border border)
        {
            var role = Roles.GetOrCreateValue(fe);
            if (!role.Classified)
            {
                var bg = border.Background;
                var res = Application.Current?.Resources;
                var isGlass = res is not null &&
                              (ReferenceEquals(bg, res.TryGetValue("GlassCardBrush", out var g1) ? g1 : null) ||
                               ReferenceEquals(bg, res.TryGetValue("GlassCardStrongBrush", out var g2) ? g2 : null));
                var c = border.CornerRadius.TopLeft;
                var circular = border.Width > 0 && Math.Abs(border.Width - border.Height) < 0.5 &&
                               Math.Abs(c - border.Width / 2) < 2;
                if (isGlass && !circular && c >= 6 && c <= 20)
                {
                    role.IsGlassCard = true;
                }
                else if (!isGlass && !circular && c >= 6 && c <= 16)
                {
                    role.IsGlassCard = false;
                }
                else
                {
                    return;
                }
                role.Classified = true;
            }

            border.CornerRadius = new CornerRadius(role.IsGlassCard ? GlassCornerRadius : OtherCornerRadius);
            return;
        }

        if (fe is Control control &&
            (fe is Button || fe is ToggleButton || fe is ComboBox || fe is TextBox ||
             fe is PasswordBox || fe is NumberBox || fe is CheckBox || fe is RadioButton))
        {
            var role = Roles.GetOrCreateValue(fe);
            if (!role.Classified)
            {
                if (control.CornerRadius.TopLeft < 6)
                {
                    return;
                }
                role.Classified = true;
            }
            control.CornerRadius = new CornerRadius(OtherCornerRadius);
        }
    }
}