using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WindGird.UI.Services;
using WindGird.UI.Services.Sharing;

namespace WindGird.UI.Views;

/// <summary>GitHub / Gitee OAuth 绑定面板，OOBE 与设置页复用。</summary>
public sealed partial class AccountBindPanel : UserControl
{
    private CancellationTokenSource? _oauthCts;
    private bool _busy;

    public event Action? AccountChanged;

    public AccountBindPanel()
    {
        InitializeComponent();
        LoadConfigFields();
        RefreshState();
    }

    private string CurrentProvider => ProviderBox.SelectedIndex == 1 ? OAuthService.Gitee : OAuthService.GitHub;

    public void SetProvider(string provider)
    {
        ProviderBox.SelectedIndex = string.Equals(provider, OAuthService.Gitee, StringComparison.OrdinalIgnoreCase) ? 1 : 0;
    }

    /// <summary>从设置重新加载 OAuth 应用配置与绑定状态（OOBE 完成或设置页刷新时调用）。</summary>
    public void ReloadFromSettings()
    {
        LoadConfigFields();
        SetProvider(AppSettings.Current.PreferredUploadProvider);
        RefreshState();
    }

    private void LoadConfigFields()
    {
        var s = AppSettings.Current;
        GitHubClientIdBox.Text = s.GitHubOAuthClientId;
        GiteeClientIdBox.Text = s.GiteeOAuthClientId;
        GiteeSecretBox.Password = s.GiteeOAuthClientSecret;
        GiteeRedirectBox.Text = s.GiteeOAuthRedirectUri;
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        OAuthButton.IsEnabled = !busy;
        PatButton.IsEnabled = !busy;
        UnbindButton.IsEnabled = !busy && AccountStore.Has(CurrentProvider);
        ProviderBox.IsEnabled = !busy;
    }

    private void RefreshState()
    {
        if (_busy)
        {
            return;
        }

        var provider = CurrentProvider;
        var record = AccountStore.Get(provider);
        if (record is null)
        {
            StatusText.Text = $"尚未绑定 {OAuthService.ProviderName(provider)} 账户";
            UnbindButton.IsEnabled = false;
            OAuthButton.Content = provider == OAuthService.Gitee ? "OAuth 绑定 Gitee" : "OAuth 绑定 GitHub";
        }
        else
        {
            var expiry = record.ExpiresAt == DateTimeOffset.MaxValue
                ? "长期有效"
                : (record.IsExpired ? "已过期，请重新绑定" : $"有效期至 {record.ExpiresAt.LocalDateTime:yyyy-MM-dd HH:mm}");
            var display = string.IsNullOrWhiteSpace(record.DisplayName) || record.DisplayName == record.Login
                ? record.Login
                : $"{record.DisplayName} (@{record.Login})";
            StatusText.Text = $"已绑定 {OAuthService.ProviderName(provider)}：{display}　·　{expiry}";
            UnbindButton.IsEnabled = true;
            OAuthButton.Content = "重新绑定";
        }
    }

    private void ProviderBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        RefreshState();
    }

    private async void OAuthButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }

        _oauthCts?.Cancel();
        _oauthCts = new CancellationTokenSource();
        var ct = _oauthCts.Token;
        var provider = CurrentProvider;

        try
        {
            if (provider == OAuthService.GitHub)
            {
                await RunGitHubDeviceFlowAsync(ct);
            }
            else
            {
                await RunGiteeOAuthAsync(ct);
            }
        }
        catch (OperationCanceledException)
        {
            StatusText.Text = "授权已取消。";
        }
        catch (Exception ex)
        {
            StatusText.Text = "绑定失败：" + ex.Message;
            AuditLog.Write("account", "oauth-bind", false, ex.Message);
        }
        finally
        {
            SetBusy(false);
            RefreshState();
        }
    }

    private async Task RunGitHubDeviceFlowAsync(CancellationToken ct)
    {
        var clientId = AppSettings.Current.GitHubOAuthClientId;
        SetBusy(true);
        StatusText.Text = "正在向 GitHub 申请设备码…";

        var info = await OAuthService.StartGitHubDeviceFlowAsync(clientId, ct);
        var openUrl = string.IsNullOrWhiteSpace(info.VerificationUriComplete)
            ? info.VerificationUri
            : info.VerificationUriComplete;

        StatusText.Text =
            $"1. 在浏览器打开 {info.VerificationUri}（已尝试自动打开）\n" +
            $"2. 输入一次性代码：{info.UserCode}\n" +
            "3. 完成授权后这里会自动更新，不用手动刷新。";

        OAuthService.OpenBrowser(openUrl);

        var record = await OAuthService.CompleteGitHubDeviceFlowAsync(clientId, info, msg =>
        {
            if (!StatusText.Text.Contains("一次性代码", StringComparison.Ordinal))
            {
                StatusText.Text = msg;
            }
        }, ct);

        StatusText.Text = $"已绑定 GitHub：@{record.Login}";
        AccountChanged?.Invoke();
    }

    private async Task RunGiteeOAuthAsync(CancellationToken ct)
    {
        var s = AppSettings.Current;
        if (string.IsNullOrWhiteSpace(s.GiteeOAuthClientId) || string.IsNullOrWhiteSpace(s.GiteeOAuthClientSecret))
        {
            throw new InvalidOperationException("请先在下方“OAuth 应用配置”里填写 Gitee Client ID 与 Client Secret，或直接用访问令牌绑定。");
        }

        if (!Uri.TryCreate(s.GiteeOAuthRedirectUri, UriKind.Absolute, out var callback) || !callback.IsLoopback)
        {
            throw new InvalidOperationException("Gitee 回调地址必须是本机回环地址，例如 http://127.0.0.1:18320/oauth/gitee/callback");
        }

        SetBusy(true);
        var state = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        var codeTask = OAuthService.WaitForGiteeAuthorizationCodeAsync(
            s.GiteeOAuthRedirectUri, state, msg => StatusText.Text = msg, ct);

        // 给监听器一点时间绑定端口，再打开浏览器
        await Task.Delay(150, ct);
        var url = OAuthService.BuildGiteeAuthorizeUrl(s.GiteeOAuthClientId, s.GiteeOAuthRedirectUri, state);
        StatusText.Text = "已在浏览器打开 Gitee 授权页，请在页面上确认授权…";
        OAuthService.OpenBrowser(url);

        var code = await codeTask;
        StatusText.Text = "已收到授权码，正在换取访问令牌…";
        var record = await OAuthService.ExchangeGiteeCodeAsync(
            s.GiteeOAuthClientId, s.GiteeOAuthClientSecret, s.GiteeOAuthRedirectUri, code, ct);

        StatusText.Text = $"已绑定 Gitee：@{record.Login}";
        AccountChanged?.Invoke();
    }

    private async void PatButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }

        var token = TokenBox.Password;
        if (string.IsNullOrWhiteSpace(token))
        {
            StatusText.Text = "请先粘贴访问令牌。";
            return;
        }

        var provider = CurrentProvider;
        try
        {
            SetBusy(true);
            StatusText.Text = $"正在用令牌验证 {OAuthService.ProviderName(provider)} 账户…";
            var record = await OAuthService.BindWithTokenAsync(provider, token);
            TokenBox.Password = string.Empty;
            StatusText.Text = $"已绑定 {OAuthService.ProviderName(provider)}：@{record.Login}";
            AccountChanged?.Invoke();
        }
        catch (Exception ex)
        {
            StatusText.Text = "令牌绑定失败：" + ex.Message;
            AuditLog.Write("account", "pat-bind", false, ex.Message);
        }
        finally
        {
            SetBusy(false);
            RefreshState();
        }
    }

    private void UnbindButton_Click(object sender, RoutedEventArgs e)
    {
        var provider = CurrentProvider;
        AccountStore.Remove(provider);
        StatusText.Text = $"已解绑 {OAuthService.ProviderName(provider)} 账户。";
        AccountChanged?.Invoke();
        RefreshState();
    }

    private void SaveConfigButton_Click(object sender, RoutedEventArgs e)
    {
        var s = AppSettings.Current;
        s.GitHubOAuthClientId = GitHubClientIdBox.Text.Trim();
        s.GiteeOAuthClientId = GiteeClientIdBox.Text.Trim();
        s.GiteeOAuthClientSecret = GiteeSecretBox.Password.Trim();
        var redirect = GiteeRedirectBox.Text.Trim();
        s.GiteeOAuthRedirectUri = string.IsNullOrWhiteSpace(redirect)
            ? "http://127.0.0.1:18320/oauth/gitee/callback"
            : redirect;
        AppSettings.Save();
        StatusText.Text = "OAuth 应用配置已保存。";
    }
}