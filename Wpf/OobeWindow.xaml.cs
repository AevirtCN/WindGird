using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using WindGird.UI.Services;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.Sharing;

namespace WindGird.Wpf;

/// <summary>
/// V1.1 统一 WPF OOBE：六步完整配置 + 一键浏览器 OAuth + 全局液态玻璃 + 完成时先快后慢的关键帧放大补间。
/// 不再出现 Client ID / Secret / 仓库 owner / repo 输入框，目标仓库固定为官方样本库。
/// </summary>
public partial class OobeWindow : Window
{
    private const int StepCount = 6;
    private static readonly string[] StepNames =
    {
        "使用条款与隐私", "实时防护与系统集成", "检测引擎", "外观与体验", "样本共享与账户", "完成"
    };

    private int _step;
    private bool _loading = true;
    private bool _completed;
    private bool _busy;
    private bool _morphed;
    private TaskCompletionSource<bool>? _tcs;

    public event Action<bool>? Finished;

    public OobeWindow()
    {
        InitializeComponent();
        GlassWindowHelper.Apply(this);

        ModelBox.ItemsSource = ModelCatalog.Models.Select(m => m.Name).ToList();
        StrengthBox.ItemsSource = new[]
        {
            ModelCatalog.GetStrength(InferenceStrength.Fast).Name,
            ModelCatalog.GetStrength(InferenceStrength.Balanced).Name,
            ModelCatalog.GetStrength(InferenceStrength.Deep).Name
        };

        RepoLinkText.Text = BuiltinOAuthConfig.SampleRepoUrl;
        LoadFromSettings();
        _loading = false;
        GoTo(0);

        Closed += (_, _) =>
        {
            if (!_completed)
            {
                _tcs?.TrySetResult(false);
                Finished?.Invoke(false);
            }
        };
    }

    public Task<bool> ShowAsync()
    {
        _tcs = new TaskCompletionSource<bool>();
        Show();
        Activate();
        return _tcs.Task;
    }

    private void LoadFromSettings()
    {
        var c = AppSettings.Current;
        RealtimeCheck.IsChecked = c.RealtimeProtection;
        SkipTrustedCheck.IsChecked = c.SkipTrustedScan;
        TrustSignedCheck.IsChecked = c.TrustSignedPublisher;
        IndependentDesktopCheck.IsChecked = c.UseIndependentDesktop;
        BrowserGuardCheck.IsChecked = c.BrowserDownloadGuardEnabled;
        LiquidGlassCheck.IsChecked = c.LiquidGlassEnabled;
        ShellCheck.IsChecked = ShellIntegration.IsRegistered;

        ModelBox.SelectedIndex = WgCompat.Clamp(ModelCatalog.IndexOf(c.ModelId), 0, ModelCatalog.Models.Count - 1);
        StrengthBox.SelectedIndex = WgCompat.Clamp(c.InferenceStrength, 0, 2);
        LiveLogCheck.IsChecked = c.LiveLogEnabled;
        ArchiveCheck.IsChecked = c.ArchiveScanEnabled;
        OverlayCheck.IsChecked = c.OverlayScanEnabled;
        EntropyCheck.IsChecked = c.EntropyCheckEnabled;
        SandboxCheck.IsChecked = c.SandboxCheckEnabled;
        ThresholdBox.Text = c.MaliciousThreshold.ToString("0.######");
        TimeoutBox.Text = c.TimeoutSeconds.ToString();
        HistoryBox.Text = c.HistoryLimit.ToString();

        ThemeBox.SelectedIndex = c.Theme switch { "Light" => 1, "Dark" => 2, _ => 0 };
        ApplyThemePreview();

        ConsentCheck.IsChecked = c.SampleUploadConsent;
        AutoUploadCheck.IsChecked = c.AutoUploadSamples;
        ProviderBox.SelectedIndex = string.Equals(c.PreferredUploadProvider, "gitee", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        RefreshAccountState();
        UpdateHints();
    }

    private string CurrentProvider => ProviderBox.SelectedIndex == 1 ? OAuthService.Gitee : OAuthService.GitHub;

    private void UpdateHints()
    {
        var model = ModelCatalog.Models[WgCompat.Clamp(ModelBox.SelectedIndex, 0, ModelCatalog.Models.Count - 1)];
        ModelHint.Text = $"{model.Description}\n{model.Advice}";
        var strength = ModelCatalog.GetStrength((InferenceStrength)WgCompat.Clamp(StrengthBox.SelectedIndex, 0, 2));
        StrengthHint.Text = $"{strength.Tagline}：{strength.Description}\n{strength.Advice}";
    }

    private void ModelBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        UpdateHints();
        var idx = WgCompat.Clamp(ModelBox.SelectedIndex, 0, ModelCatalog.Models.Count - 1);
        ThresholdBox.Text = ModelCatalog.Models[idx].DefaultThreshold.ToString("0.######");
    }

    private void StrengthBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_loading) UpdateHints();
    }

    private void ThemeBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_loading) ApplyThemePreview();
    }

    private void ProviderBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        RefreshAccountState();
    }

    private void ApplyThemePreview()
    {
        var dark = ThemeBox.SelectedIndex == 2 ||
                   (ThemeBox.SelectedIndex == 0 && IsSystemDark());
        if (dark)
        {
            ShellBorder.Background = (Brush)FindResource("GlassBackgroundDark");
        }
        else
        {
            ShellBorder.Background = (Brush)FindResource("GlassBackground");
        }
    }

    private static bool IsSystemDark()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is int v && v == 0;
        }
        catch { return false; }
    }

    private void RefreshAccountState()
    {
        var provider = CurrentProvider;
        var record = AccountStore.Get(provider);
        UnbindButton.IsEnabled = !_busy && record is not null;
        OAuthButton.IsEnabled = !_busy;
        if (record is null)
        {
            AccountStatusText.Text = $"尚未绑定 {OAuthService.ProviderName(provider)} 账户，点击“一键浏览器授权”会自动打开授权页。";
            OAuthButton.Content = provider == OAuthService.Gitee ? "一键授权 Gitee" : "一键授权 GitHub";
        }
        else
        {
            var expiry = record.ExpiresAt == DateTimeOffset.MaxValue
                ? "长期有效"
                : record.IsExpired ? "已过期，请重新授权" : $"有效期至 {record.ExpiresAt.LocalDateTime:yyyy-MM-dd HH:mm}";
            AccountStatusText.Text = $"已绑定 {OAuthService.ProviderName(provider)}：@{record.Login}　·　{expiry}";
            OAuthButton.Content = "重新授权";
        }
    }

    private void GoTo(int step)
    {
        _step = WgCompat.Clamp(step, 0, StepCount - 1);
        var panels = new FrameworkElement[]
        {
            WelcomePanel, ProtectionPanel, EnginePanel, AppearancePanel, SharingPanel, FinishPanel
        };
        for (var i = 0; i < panels.Length; i++)
        {
            panels[i].Visibility = i == _step ? Visibility.Visible : Visibility.Collapsed;
        }
        StepLabel.Text = $"第 {_step + 1} / {StepCount} 步 · {StepNames[_step]}";
        BackButton.Visibility = _step == 0 ? Visibility.Collapsed : Visibility.Visible;
        CancelButton.Content = _step == 0 ? "退出" : "取消";
        NextButton.Content = _step == StepCount - 1 ? "完成并进入 WindGird" : "下一步";
        ErrorText.Visibility = Visibility.Collapsed;
        if (_step == StepCount - 1) BuildSummary();
    }

    private void BuildSummary()
    {
        var model = ModelCatalog.Models[WgCompat.Clamp(ModelBox.SelectedIndex, 0, ModelCatalog.Models.Count - 1)];
        var strength = ModelCatalog.GetStrength((InferenceStrength)WgCompat.Clamp(StrengthBox.SelectedIndex, 0, 2));
        var provider = CurrentProvider;
        var account = AccountStore.Get(provider);
        var share = !ConsentCheck.IsChecked == true
            ? "不上传样本（已关闭）"
            : $"允许上传（手动{(AutoUploadCheck.IsChecked == true ? " + 自动" : "")}）→ {OAuthService.ProviderName(provider)} @{account?.Login ?? "(未绑定)"} → {BuiltinOAuthConfig.SampleRepoUrl}";
        SummaryText.Text =
            $"• 实时防护：{On(RealtimeCheck)}　·　右键菜单：{On(ShellCheck)}　·　浏览器下载阻断：{On(BrowserGuardCheck)}\n" +
            $"• 发布者签名信任：{On(TrustSignedCheck)}　·　信任区直接放行：{On(SkipTrustedCheck)}\n" +
            $"• 检测模型：{model.Name}　·　推理强度：{strength.Name}\n" +
            $"• 压缩包扫描：{On(ArchiveCheck)}　·　数据叠加扫描：{On(OverlayCheck)}　·　熵值：{On(EntropyCheck)}　·　沙箱：{On(SandboxCheck)}\n" +
            $"• 恶意阈值：{ThresholdBox.Text}　·　单文件超时：{TimeoutBox.Text} 秒　·　历史保留：{HistoryBox.Text} 条\n" +
            $"• 主题：{(ThemeBox.SelectedIndex == 1 ? "浅色" : ThemeBox.SelectedIndex == 2 ? "深色" : "跟随系统")}　·　全局液态玻璃：{On(LiquidGlassCheck)}\n" +
            $"• 样本共享：{share}";
    }

    private static string On(System.Windows.Controls.Primitives.ToggleButton cb) => cb.IsChecked == true ? "开启" : "关闭";

    private void BackButton_Click(object sender, RoutedEventArgs e)
    {
        if (_step > 0 && !_busy) GoTo(_step - 1);
    }

    private async void NextButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (_step == 0 && TermsCheck.IsChecked != true)
        {
            ShowError("请先阅读并勾选“我已阅读并同意上述使用条款与隐私说明”。");
            return;
        }
        if (_step == 4 && ConsentCheck.IsChecked == true)
        {
            if (!AccountStore.Has(OAuthService.GitHub) && !AccountStore.Has(OAuthService.Gitee))
            {
                ShowError("已同意上传样本，但还没有绑定 GitHub 或 Gitee 账户。请先点击“一键浏览器授权”，或关闭“同意上传样本”。");
                return;
            }
        }
        if (_step < StepCount - 1)
        {
            GoTo(_step + 1);
            return;
        }
        await FinishAsync();
    }

    private async Task FinishAsync()
    {
        try
        {
            _busy = true;
            NextButton.IsEnabled = false;
            var c = AppSettings.Current;
            c.RealtimeProtection = RealtimeCheck.IsChecked == true;
            c.SkipTrustedScan = SkipTrustedCheck.IsChecked == true;
            c.TrustSignedPublisher = TrustSignedCheck.IsChecked == true;
            c.UseIndependentDesktop = IndependentDesktopCheck.IsChecked == true;
            c.BrowserDownloadGuardEnabled = BrowserGuardCheck.IsChecked == true;
            c.LiquidGlassEnabled = LiquidGlassCheck.IsChecked == true;
            c.ModelId = ModelCatalog.Models[WgCompat.Clamp(ModelBox.SelectedIndex, 0, ModelCatalog.Models.Count - 1)].Id;
            c.InferenceStrength = WgCompat.Clamp(StrengthBox.SelectedIndex, 0, 2);
            c.LiveLogEnabled = LiveLogCheck.IsChecked == true;
            c.ArchiveScanEnabled = ArchiveCheck.IsChecked == true;
            c.OverlayScanEnabled = OverlayCheck.IsChecked == true;
            c.EntropyCheckEnabled = EntropyCheck.IsChecked == true;
            c.SandboxCheckEnabled = SandboxCheck.IsChecked == true;
            c.MaliciousThreshold = double.TryParse(ThresholdBox.Text, out var th) ? WgCompat.Clamp(th, 0.5, 0.99999) : 0.90;
            c.TimeoutSeconds = int.TryParse(TimeoutBox.Text, out var to) ? WgCompat.Clamp(to, 5, 600) : 60;
            c.HistoryLimit = int.TryParse(HistoryBox.Text, out var hl) ? WgCompat.Clamp(hl, 20, 5000) : 200;
            c.Theme = ThemeBox.SelectedIndex switch { 1 => "Light", 2 => "Dark", _ => "System" };
            c.SampleUploadConsent = ConsentCheck.IsChecked == true;
            c.AutoUploadSamples = AutoUploadCheck.IsChecked == true && c.SampleUploadConsent;
            c.PreferredUploadProvider = ProviderBox.SelectedIndex == 1 ? "gitee" : "github";
            c.SampleRepoOwner = BuiltinOAuthConfig.SampleRepoOwner;
            c.SampleRepoName = BuiltinOAuthConfig.SampleRepoName;
            c.SampleMaxSizeMb = WgCompat.Clamp(c.SampleMaxSizeMb, 1, 200);
            c.OobeCompleted = true;
            AppSettings.Save();

            try
            {
                if (ShellCheck.IsChecked == true && !ShellIntegration.IsRegistered) ShellIntegration.Register();
                else if (ShellCheck.IsChecked != true && ShellIntegration.IsRegistered) ShellIntegration.Unregister();
            }
            catch (Exception ex)
            {
                AuditLog.Write("shell", "oobe", false, ex.Message);
            }

            AuditLog.Write("oobe", "complete", true, $"model={c.ModelId} strength={c.InferenceStrength} share={c.SampleUploadConsent}");
            _completed = true;
            _tcs?.TrySetResult(true);
            Finished?.Invoke(true);
            _ = MorphToMainAsync();
        }
        catch (Exception ex)
        {
            NextButton.IsEnabled = true;
            ShowError("保存配置失败：" + ex.Message);
        }
        finally
        {
            _busy = false;
        }
        await Task.CompletedTask;
    }

    /// <summary>关键帧补间：先快后慢把 OOBE 窗口放大到主窗口尺寸，等主界面就绪后再淡出交接。</summary>
    private async Task MorphToMainAsync()
    {
        if (_morphed) return;
        _morphed = true;
        await Dispatcher.InvokeAsync(() =>
        {
            NextButton.IsEnabled = false;
            BackButton.IsEnabled = false;
            CancelButton.IsEnabled = false;
            var wa = SystemParameters.WorkArea;
            var targetW = Math.Min(1080, wa.Width - 40);
            var targetH = Math.Min(720, wa.Height - 40);
            var targetLeft = wa.Left + (wa.Width - targetW) / 2;
            var targetTop = wa.Top + (wa.Height - targetH) / 2;
            var duration = TimeSpan.FromMilliseconds(760);
            Animate(WidthProperty, Width, targetW, duration);
            Animate(HeightProperty, Height, targetH, duration);
            Animate(LeftProperty, Left, targetLeft, duration);
            Animate(TopProperty, Top, targetTop, duration);
        });
    }

    private void Animate(DependencyProperty prop, double from, double to, TimeSpan duration)
    {
        var anim = new DoubleAnimationUsingKeyFrames { Duration = new Duration(duration), FillBehavior = FillBehavior.HoldEnd };
        // 45% 处已经完成约 82% 的放大，形成“先快后慢”的观感
        anim.KeyFrames.Add(new SplineDoubleKeyFrame(from, KeyTime.FromTimeSpan(TimeSpan.Zero)));
        anim.KeyFrames.Add(new SplineDoubleKeyFrame(from + (to - from) * 0.82,
            KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(duration.TotalMilliseconds * 0.42)),
            new KeySpline(0.12, 0.86, 0.25, 1)));
        anim.KeyFrames.Add(new SplineDoubleKeyFrame(to,
            KeyTime.FromTimeSpan(duration),
            new KeySpline(0.2, 0.7, 0.25, 1)));
        BeginAnimation(prop, anim);
    }

    public void CompleteHandoff()
    {
        if (!IsLoaded) return;
        var fade = new DoubleAnimation(Opacity, 0, TimeSpan.FromMilliseconds(260))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn }
        };
        fade.Completed += (_, _) => Close();
        BeginAnimation(OpacityProperty, fade);
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        Close();
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        Close();
    }

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed) DragMove();
        e.Handled = true;
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
    }

    // ================= 一键浏览器 OAuth =================

    private async void OAuthButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        _busy = true;
        RefreshAccountState();
        var provider = CurrentProvider;
        try
        {
            if (provider == OAuthService.GitHub)
            {
                var clientId = BuiltinOAuthConfig.ResolveGitHubClientId();
                AccountStatusText.Text = "正在向 GitHub 申请设备码…";
                var info = await OAuthService.StartGitHubDeviceFlowAsync(clientId);
                var url = string.IsNullOrWhiteSpace(info.VerificationUriComplete) ? info.VerificationUri : info.VerificationUriComplete;
                AccountStatusText.Text = $"已在浏览器打开 GitHub 授权页。一次性代码：{info.UserCode}，确认后自动完成。";
                OAuthService.OpenBrowser(url);
                var record = await OAuthService.CompleteGitHubDeviceFlowAsync(clientId, info, msg => Dispatcher.Invoke(() => AccountStatusText.Text = msg));
                AccountStatusText.Text = $"已绑定 GitHub：@{record.Login}";
            }
            else
            {
                var clientId = BuiltinOAuthConfig.ResolveGiteeClientId();
                var secret = BuiltinOAuthConfig.ResolveGiteeClientSecret();
                var redirect = BuiltinOAuthConfig.ResolveGiteeRedirectUri();
                if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(secret))
                {
                    throw new InvalidOperationException("内置 Gitee OAuth 应用尚未配置，请联系维护者在 BuiltinOAuthConfig 中填入 Client ID / Secret。");
                }
                var stateBytes = new byte[16]; using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create()) rng.GetBytes(stateBytes); var state = WgCompat.Hex(stateBytes);
                var codeTask = OAuthService.WaitForGiteeAuthorizationCodeAsync(redirect, state, msg => Dispatcher.Invoke(() => AccountStatusText.Text = msg));
                await Task.Delay(150);
                OAuthService.OpenBrowser(OAuthService.BuildGiteeAuthorizeUrl(clientId, redirect, state));
                AccountStatusText.Text = "已在浏览器打开 Gitee 授权页，请在页面上确认授权…";
                var code = await codeTask;
                var record = await OAuthService.ExchangeGiteeCodeAsync(clientId, secret, redirect, code);
                AccountStatusText.Text = $"已绑定 Gitee：@{record.Login}";
            }
            AuditLog.Write("account", "oobe-oauth", true, provider);
        }
        catch (Exception ex)
        {
            AccountStatusText.Text = "授权失败：" + ex.Message;
            AuditLog.Write("account", "oobe-oauth", false, ex.Message);
        }
        finally
        {
            _busy = false;
            RefreshAccountState();
        }
    }

    private void UnbindButton_Click(object sender, RoutedEventArgs e)
    {
        AccountStore.Remove(CurrentProvider);
        RefreshAccountState();
    }

    private void PatToggleButton_Click(object sender, RoutedEventArgs e)
    {
        PatPanel.Visibility = PatPanel.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
    }

    private async void PatButton_Click(object sender, RoutedEventArgs e)
    {
        var token = TokenBox.Password;
        if (string.IsNullOrWhiteSpace(token)) return;
        try
        {
            _busy = true;
            AccountStatusText.Text = "正在验证访问令牌…";
            var record = await OAuthService.BindWithTokenAsync(CurrentProvider, token);
            TokenBox.Password = string.Empty;
            AccountStatusText.Text = $"已绑定 {OAuthService.ProviderName(CurrentProvider)}：@{record.Login}";
        }
        catch (Exception ex)
        {
            AccountStatusText.Text = "令牌绑定失败：" + ex.Message;
        }
        finally
        {
            _busy = false;
            RefreshAccountState();
        }
    }
}