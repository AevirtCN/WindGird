using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WindGird.UI.Services;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.Realtime;
using WindGird.UI.Services.Security;
using WindGird.UI.Services.Sharing;

namespace WindGird.UI.Views;

/// <summary>首次启动引导（OOBE）：条款、防护、检测引擎、外观、样本共享与账户。</summary>
public sealed partial class OobeWindow : Window
{
    private const int StepCount = 6;

    private static readonly string[] StepNames =
    {
        "使用条款与隐私",
        "实时防护与系统集成",
        "检测引擎",
        "外观",
        "样本共享与账户",
        "完成"
    };

    private int _step;
    private bool _completed;
    private bool _loading = true;
    private TaskCompletionSource<bool>? _tcs;

    public OobeWindow()
    {
        InitializeComponent();

        Title = "WindGird Plus 首次配置";
        try
        {
            AppWindow.Resize(new Windows.Graphics.SizeInt32(940, 720));
            var ico = Path.Combine(AppContext.BaseDirectory, "Assets", "WindGird.ico");
            if (File.Exists(ico))
            {
                AppWindow.SetIcon(ico);
            }
        }
        catch
        {
            // 外观设置失败不影响引导
        }

        ModelBox.ItemsSource = ModelCatalog.Models.Select(m => m.Name).ToList();
        StrengthBox.ItemsSource = new[]
        {
            ModelCatalog.GetStrength(InferenceStrength.Fast).Name,
            ModelCatalog.GetStrength(InferenceStrength.Balanced).Name,
            ModelCatalog.GetStrength(InferenceStrength.Deep).Name
        };

        LoadFromSettings();
        _loading = false;

        Closed += (_, _) =>
        {
            if (!_completed)
            {
                _tcs?.TrySetResult(false);
            }
        };

        GoTo(0);
    }

    public Task<bool> ShowAsync()
    {
        _tcs = new TaskCompletionSource<bool>();
        Activate();
        return _tcs.Task;
    }

    private void LoadFromSettings()
    {
        var c = AppSettings.Current;

        RealtimeCheck.IsOn = c.RealtimeProtection;
        SkipTrustedCheck.IsOn = c.SkipTrustedScan;
        TrustSignedCheck.IsOn = c.TrustSignedPublisher;
        IndependentDesktopCheck.IsOn = c.UseIndependentDesktop;
        ShellCheck.IsOn = ShellIntegration.IsRegistered;

        ModelBox.SelectedIndex = Math.Clamp(ModelCatalog.IndexOf(c.ModelId), 0, ModelCatalog.Models.Count - 1);
        StrengthBox.SelectedIndex = Math.Clamp(c.InferenceStrength, 0, 2);
        LiveLogCheck.IsOn = c.LiveLogEnabled;
        ArchiveCheck.IsOn = c.ArchiveScanEnabled;
        OverlayCheck.IsOn = c.OverlayScanEnabled;
        EntropyCheck.IsOn = c.EntropyCheckEnabled;
        SandboxCheck.IsOn = c.SandboxCheckEnabled;
        ThresholdBox.Value = c.MaliciousThreshold;
        TimeoutBox.Value = c.TimeoutSeconds;
        HistoryBox.Value = c.HistoryLimit;

        ThemeBox.SelectedIndex = c.Theme switch
        {
            "Light" => 1,
            "Dark" => 2,
            _ => 0
        };
        ApplyThemePreview();

        ConsentCheck.IsOn = c.SampleUploadConsent;
        AutoUploadCheck.IsOn = c.AutoUploadSamples;
        ProviderBox.SelectedIndex = string.Equals(c.PreferredUploadProvider, "gitee", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        RepoOwnerBox.Text = c.SampleRepoOwner;
        RepoNameBox.Text = c.SampleRepoName;
        MaxSizeBox.Value = c.SampleMaxSizeMb;
        AccountPanel.SetProvider(c.PreferredUploadProvider);
        AccountPanel.AccountChanged += () => { };

        UpdateHints();
    }

    private void UpdateHints()
    {
        var modelIdx = Math.Clamp(ModelBox.SelectedIndex, 0, ModelCatalog.Models.Count - 1);
        var model = ModelCatalog.Models[modelIdx];
        ModelHint.Text = $"{model.Description}\n{model.Advice}";

        var strength = ModelCatalog.GetStrength((InferenceStrength)Math.Clamp(StrengthBox.SelectedIndex, 0, 2));
        StrengthHint.Text = $"{strength.Tagline}：{strength.Description}\n{strength.Advice}";
    }

    private void ModelBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_loading)
        {
            UpdateHints();
            // 与设置页一致：切换模型时同步换成该模型的推荐阈值
            var idx = Math.Clamp(ModelBox.SelectedIndex, 0, ModelCatalog.Models.Count - 1);
            ThresholdBox.Value = ModelCatalog.Models[idx].DefaultThreshold;
        }
    }

    private void StrengthBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_loading)
        {
            UpdateHints();
        }
    }

    private void ThemeBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_loading)
        {
            ApplyThemePreview();
        }
    }

    private void ProviderBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_loading)
        {
            AccountPanel.SetProvider(ProviderBox.SelectedIndex == 1 ? OAuthService.Gitee : OAuthService.GitHub);
        }
    }

    private void ApplyThemePreview()
    {
        RootGrid.RequestedTheme = ThemeBox.SelectedIndex switch
        {
            1 => ElementTheme.Light,
            2 => ElementTheme.Dark,
            _ => ElementTheme.Default
        };
    }

    private void GoTo(int step)
    {
        _step = Math.Clamp(step, 0, StepCount - 1);

        var panels = new UIElement[]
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
        ErrorBar.IsOpen = false;

        if (_step == StepCount - 1)
        {
            BuildSummary();
        }
    }

    private void BackButton_Click(object sender, RoutedEventArgs e)
    {
        if (_step > 0)
        {
            GoTo(_step - 1);
        }
    }

    private async void NextButton_Click(object sender, RoutedEventArgs e)
    {
        if (_step == 0)
        {
            if (TermsCheck.IsChecked != true)
            {
                ShowError("请先阅读并勾选“我已阅读并同意上述使用条款与隐私说明”。");
                return;
            }
        }
        else if (_step == 4)
        {
            if (ConsentCheck.IsOn)
            {
                var providers = new[] { OAuthService.GitHub, OAuthService.Gitee };
                if (!providers.Any(AccountStore.Has))
                {
                    ShowError("已同意上传样本，但还没有绑定 GitHub 或 Gitee 账户。请先绑定一个账户，或关闭“同意上传病毒样本”。");
                    return;
                }
            }

            if (string.IsNullOrWhiteSpace(RepoOwnerBox.Text) || string.IsNullOrWhiteSpace(RepoNameBox.Text))
            {
                ShowError("请填写目标样本库仓库的 owner 与 repo。");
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
            NextButton.IsEnabled = false;

            var c = AppSettings.Current;
            c.RealtimeProtection = RealtimeCheck.IsOn;
            c.SkipTrustedScan = SkipTrustedCheck.IsOn;
            c.TrustSignedPublisher = TrustSignedCheck.IsOn;
            c.UseIndependentDesktop = IndependentDesktopCheck.IsOn;
            c.ModelId = ModelCatalog.Models[Math.Clamp(ModelBox.SelectedIndex, 0, ModelCatalog.Models.Count - 1)].Id;
            c.InferenceStrength = Math.Clamp(StrengthBox.SelectedIndex, 0, 2);
            c.LiveLogEnabled = LiveLogCheck.IsOn;
            c.ArchiveScanEnabled = ArchiveCheck.IsOn;
            c.OverlayScanEnabled = OverlayCheck.IsOn;
            c.EntropyCheckEnabled = EntropyCheck.IsOn;
            c.SandboxCheckEnabled = SandboxCheck.IsOn;
            c.MaliciousThreshold = Math.Round(double.IsNaN(ThresholdBox.Value) ? 0.90 : Math.Clamp(ThresholdBox.Value, 0.5, 0.99999), 6);
            c.TimeoutSeconds = (int)Math.Round(double.IsNaN(TimeoutBox.Value) ? 60 : TimeoutBox.Value);
            c.HistoryLimit = (int)Math.Round(double.IsNaN(HistoryBox.Value) ? 200 : HistoryBox.Value);
            c.Theme = ThemeBox.SelectedIndex switch
            {
                1 => "Light",
                2 => "Dark",
                _ => "System"
            };
            c.SampleUploadConsent = ConsentCheck.IsOn;
            c.AutoUploadSamples = AutoUploadCheck.IsOn && ConsentCheck.IsOn;
            c.PreferredUploadProvider = ProviderBox.SelectedIndex == 1 ? "gitee" : "github";
            c.SampleRepoOwner = RepoOwnerBox.Text.Trim();
            c.SampleRepoName = RepoNameBox.Text.Trim();
            c.SampleMaxSizeMb = (int)Math.Round(double.IsNaN(MaxSizeBox.Value) ? 24 : MaxSizeBox.Value);
            c.OobeCompleted = true;

            AppSettings.Save();

            try
            {
                if (ShellCheck.IsOn && !ShellIntegration.IsRegistered)
                {
                    ShellIntegration.Register();
                }
                else if (!ShellCheck.IsOn && ShellIntegration.IsRegistered)
                {
                    ShellIntegration.Unregister();
                }
            }
            catch (Exception ex)
            {
                AuditLog.Write("shell", "oobe", false, ex.Message);
            }

            var guard = RealtimeGuard.Instance;
            if (c.RealtimeProtection && !guard.IsRunning)
            {
                guard.Start();
            }
            else if (!c.RealtimeProtection && guard.IsRunning)
            {
                guard.Stop();
            }

            AuditLog.Write("oobe", "complete", true, $"model={c.ModelId} strength={c.InferenceStrength} share={c.SampleUploadConsent}");
            _completed = true;
            _tcs?.TrySetResult(true);
            Close();
        }
        catch (Exception ex)
        {
            NextButton.IsEnabled = true;
            ShowError("保存配置失败：" + ex.Message);
            AuditLog.Write("oobe", "complete", false, ex.Message);
        }

        await Task.CompletedTask;
    }

    private void BuildSummary()
    {
        var modelIdx = Math.Clamp(ModelBox.SelectedIndex, 0, ModelCatalog.Models.Count - 1);
        var model = ModelCatalog.Models[modelIdx];
        var strength = ModelCatalog.GetStrength((InferenceStrength)Math.Clamp(StrengthBox.SelectedIndex, 0, 2));
        var provider = ProviderBox.SelectedIndex == 1 ? OAuthService.Gitee : OAuthService.GitHub;
        var account = AccountStore.Get(provider);

        var shareText = !ConsentCheck.IsOn
            ? "不上传样本（已关闭）"
            : $"允许上传（手动{(AutoUploadCheck.IsOn ? " + 自动" : "")}）→ {provider} @{account?.Login ?? "(未绑定)"} 的仓库 {RepoOwnerBox.Text.Trim()}/{RepoNameBox.Text.Trim()}";

        SummaryText.Text =
            $"• 实时防护：{(RealtimeCheck.IsOn ? "开启" : "关闭")}　·　右键菜单：{(ShellCheck.IsOn ? "已加入" : "未加入")}\n" +
            $"• 发布者签名信任：{(TrustSignedCheck.IsOn ? "开启" : "关闭")}　·　信任区直接放行：{(SkipTrustedCheck.IsOn ? "开启" : "关闭")}\n" +
            $"• 检测模型：{model.Name}　·　推理强度：{strength.Name}\n" +
            $"• 压缩包扫描：{(ArchiveCheck.IsOn ? "开启" : "关闭")}　·　数据叠加扫描：{(OverlayCheck.IsOn ? "开启" : "关闭")}\n" +
            $"• 熵值检测：{(EntropyCheck.IsOn ? "开启" : "关闭")}　·　沙箱检测：{(SandboxCheck.IsOn ? "开启" : "关闭")}　·　实时日志：{(LiveLogCheck.IsOn ? "开启" : "关闭")}\n" +
            $"• 恶意阈值：{ThresholdBox.Value:0.######}　·　单文件超时：{TimeoutBox.Value:0} 秒　·　历史保留：{HistoryBox.Value:0} 条\n" +
            $"• 主题：{(ThemeBox.SelectedIndex == 1 ? "浅色" : ThemeBox.SelectedIndex == 2 ? "深色" : "跟随系统")}\n" +
            $"• 样本共享：{shareText}";
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }

    private void ShowError(string message)
    {
        ErrorBar.Message = message;
        ErrorBar.IsOpen = true;
    }
}