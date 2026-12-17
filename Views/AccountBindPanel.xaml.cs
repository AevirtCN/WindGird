using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WindGird.UI.Services;
using WindGird.UI.Services.Sharing;

namespace WindGird.UI.Views;

/// <summary>V1.1 GitHub / Gitee 一键浏览器 OAuth 绑定面板：不暴露 Client ID / Secret / 仓库字段。</summary>
public sealed partial class AccountBindPanel : UserControl
{
    private CancellationTokenSource? _oauthCts;
    private bool _busy;

    public event Action? AccountChanged;

    public AccountBindPanel()
    {
        InitializeComponent();
        RefreshState();
    }

    private string CurrentProvider => ProviderBox.SelectedIndex == 1 ? OAuthService.Gitee : OAuthService.GitHub;

    public void SetProvider(string provider)
    {
        ProviderBox.SelectedIndex = string.Equals(provider, OAuthService.Gitee, StringComparison.OrdinalIgnoreCase) ? 1 : 0;
    }

    public void ReloadFromSettings()
    {
        SetProvider(AppSettings.Current.PreferredUploadProvider);
        RefreshState();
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
        if (_busy) return;
        var provider = CurrentProvider;
        var record = AccountStore.Get(provider);
        if (record is null)
        {
            StatusText.Text = $"尚未绑定 {OAuthService.ProviderName(provider)} 账户";
            UnbindButton.IsEnabled = false;
            OAuthButton.Content = provider == OAuthService.Gitee ? "一键授权 Gitee" : "一键授权 GitHub";
        }
        else
        {
            var expiry = record.ExpiresAt == DateTimeOffset.MaxValue
                ? "长期有效"
                : (record.IsExpired ? "已过期，请重新授权" : $"有效期至 {record.ExpiresAt.LocalDateTime:yyyy-MM-dd HH:mm}");
            var display = string.IsNullOrWhiteSpace(record.DisplayName) || record.DisplayName == record.Login
                ? record.Login
                : $"{record.DisplayName} (@{record.Login})";
            StatusText.Text = $"已绑定 {OAuthService.ProviderName(provider)}：{display}　·　{expiry}";
            UnbindButton.IsEnabled = true;
            OAuthButton.Content = "重新授权";
        }
    }

    private void ProviderBox_SelectionChanged(object sender, SelectionChangedEventArgs e) => RefreshState();

    private async void OAuthButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        _oauthCts?.Cancel();
        _oauthCts = new CancellationTokenSource();
        var ct = _oauthCts.Token;
        var provider = CurrentProvider;

        try
        {
            if (provider == OAuthService.GitHub) await RunGitHubDeviceFlowAsync(ct);
            else await RunGiteeOAuthAsync(ct);
        }
        catch (OperationCanceledException) { StatusText.Text = "授权已取消。"; }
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
        var clientId = BuiltinOAuthConfig.ResolveGitHubClientId();
        SetBusy(true);
        StatusText.Text = "正在向 GitHub 申请设备码…";
        var info = await OAuthService.StartGitHubDeviceFlowAsync(clientId, ct);
        var openUrl = string.IsNullOrWhiteSpace(info.VerificationUriComplete) ? info.VerificationUri : info.VerificationUriComplete;
        StatusText.Text = $"已在浏览器打开 GitHub 授权页，一次性代码 {info.UserCode}，完成后自动绑定。";
        OAuthService.OpenBrowser(openUrl);
        var record = await OAuthService.CompleteGitHubDeviceFlowAsync(clientId, info, msg => StatusText.Text = msg, ct);
        StatusText.Text = $"已绑定 GitHub：@{record.Login}";
        AccountChanged?.Invoke();
    }

    private async Task RunGiteeOAuthAsync(CancellationToken ct)
    {
        var clientId = BuiltinOAuthConfig.ResolveGiteeClientId();
        var secret = BuiltinOAuthConfig.ResolveGiteeClientSecret();
        var redirect = BuiltinOAuthConfig.ResolveGiteeRedirectUri();
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(secret))
        {
            throw new InvalidOperationException("内置 Gitee OAuth 应用尚未配置，请联系维护者在 BuiltinOAuthConfig 中填入 Client ID / Secret。");
        }

        SetBusy(true);
        var state = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        var codeTask = OAuthService.WaitForGiteeAuthorizationCodeAsync(redirect, state, msg => StatusText.Text = msg, ct);
        await Task.Delay(150, ct);
        StatusText.Text = "已在浏览器打开 Gitee 授权页，请在页面上确认授权…";
        OAuthService.OpenBrowser(OAuthService.BuildGiteeAuthorizeUrl(clientId, redirect, state));
        var code = await codeTask;
        StatusText.Text = "已收到授权码，正在换取访问令牌…";
        var record = await OAuthService.ExchangeGiteeCodeAsync(clientId, secret, redirect, code, ct);
        StatusText.Text = $"已绑定 Gitee：@{record.Login}";
        AccountChanged?.Invoke();
    }

    private async void PatButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var token = TokenBox.Password;
        if (string.IsNullOrWhiteSpace(token)) { StatusText.Text = "请先粘贴访问令牌。"; return; }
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
}