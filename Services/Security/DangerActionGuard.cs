using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.System;
using Windows.UI;
using WindGird.UI.Services;

namespace WindGird.UI.Services.Security;

/// <summary>
/// 危险操作的统一入口：随机 6 位码 + 手动输入。
///
/// 这里踩过两个坑，都修掉了：
///   1. 以前点对话框旁边的空白，会被算成"提交了一次错误验证码"，三次点歪就自动关掉 ——
///      所以怎么输都输不进去。现在只有"点确认"或"在输入框里按回车"才算提交，
///      点别处只是把焦点还给输入框，不计数、不关闭。
///   2. 确认按钮在没输满 6 位时是禁用的，不会误触。
///
/// 验证有三级，逐级退让，只为了一件事：不能把用户锁在门外。
///   ① 独立门桌面（SecureDesktopGate 的 A 模式）：最强的隔离，但远程软件只镜像 Default 桌面，
///      用户那边看到的是空白，所以必须靠"20 秒无输入"识别并自动退回。
///   ② 同桌面全屏遮罩（B 模式）：能看见、能输入，代价是挡不住截屏。
///   ③ 应用内 ContentDialog：最后一道，任何环境下都问得到。
/// </summary>
public static class DangerActionGuard
{
    private const int MaxAttempts = 3;

    public static async Task<bool> ConfirmAsync(XamlRoot? xamlRoot, string title, string message)
    {
        try { Services.Recording.ProtectionRecorder.MarkRisky("风险操作", title); } catch { }
        if (xamlRoot is null)
        {
            AuditLog.Write("gate", "refuse", false, "no-xamlroot");
            return false;
        }

        // 首选原生安全桌面：真开一个内核桌面对象、把输入桌面整体切过去，
        // 旁边的窗口连键鼠消息都收不到。门起不来（权限不足）或者
        // 用户那一侧看不见门桌面（远程软件只镜像 Default），都会退到下面的应用内对话框。
        var native = await SecureDesktopGate.ConfirmAsync(title, message);
        if (native is SecureDesktopGate.Result.Confirmed or SecureDesktopGate.Result.Cancelled)
        {
            AuditLog.Write("gate", "via-native", true, native.ToString());
            return native == SecureDesktopGate.Result.Confirmed;
        }

        AuditLog.Write("gate", "fallback-dialog", true, native.ToString());
        var code = System.Security.Cryptography.RandomNumberGenerator.GetInt32(100000, 1000000).ToString();

        var errorText = new TextBlock
        {
            FontSize = 12,
            Visibility = Visibility.Collapsed,
            TextWrapping = TextWrapping.Wrap,
            Foreground = new SolidColorBrush(Color.FromArgb(255, 0xC4, 0x2B, 0x1C))
        };

        var codeText = new TextBlock
        {
            Text = code,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 30,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            IsTextSelectionEnabled = false,
            Margin = new Thickness(0, 8, 0, 4)
        };

        var box = new TextBox
        {
            PlaceholderText = "输入上面的 6 位数字（回车提交）",
            MaxLength = 6,
            Width = 240,
            HorizontalAlignment = HorizontalAlignment.Left
        };

        var panel = new StackPanel { Spacing = 8, MinWidth = 400 };
        panel.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap, FontSize = 13 });
        panel.Children.Add(codeText);
        panel.Children.Add(box);
        panel.Children.Add(errorText);

        var dialog = new ContentDialog
        {
            XamlRoot = xamlRoot,
            Title = title,
            Content = panel,
            PrimaryButtonText = "确认",
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false
        };

        var attempts = 0;
        var confirmed = false;

        // 只有"提交"这一个动作会校验；点空白、点别处都不算
        var submit = new Func<bool>(() =>
        {
            var typed = (box.Text ?? string.Empty).Trim();
            if (typed.Length != 6)
            {
                return false;
            }

            if (typed == code)
            {
                return true;
            }

            attempts++;
            box.Text = string.Empty;

            if (attempts >= MaxAttempts)
            {
                errorText.Text = "验证码错误 3 次，已取消本次操作。";
                errorText.Visibility = Visibility.Visible;
                return false;
            }

            errorText.Text = $"验证码不正确，还可尝试 {MaxAttempts - attempts} 次";
            errorText.Visibility = Visibility.Visible;
            return false;
        });

        box.TextChanged += (_, _) =>
        {
            var len = (box.Text ?? string.Empty).Trim().Length;
            dialog.IsPrimaryButtonEnabled = len == 6;
        };

        box.KeyDown += (_, e) =>
        {
            if (e.Key == VirtualKey.Enter)
            {
                e.Handled = true;
                if (submit())
                {
                    confirmed = true;
                    dialog.Hide();
                }
                else if (attempts >= MaxAttempts)
                {
                    dialog.Hide();
                }
            }
        };

        var result = await dialog.ShowAsync();
        if (result != ContentDialogResult.Primary)
        {
            return false;
        }

        return confirmed || submit();
    }
}