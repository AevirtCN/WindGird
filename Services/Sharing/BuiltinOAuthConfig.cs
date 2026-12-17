namespace WindGird.UI.Services.Sharing;

/// <summary>
/// V1.1.0 内置 OAuth 应用与样本库配置。
/// 界面不再让用户填写 Client ID / Secret / 仓库所有者；维护者只需在这里填一次发布应用的凭据。
/// 也支持用环境变量 WINDGIRD_GITHUB_CLIENT_ID / WINDGIRD_GITEE_CLIENT_ID / WINDGIRD_GITEE_CLIENT_SECRET 覆盖，方便本地调试。
/// </summary>
public static class BuiltinOAuthConfig
{
    // 发布前由维护者填写；保持为空时，一键授权会明确提示“内置 OAuth 应用未配置”，不会回退到让用户手填。
    public const string GitHubClientId = "";
    public const string GiteeClientId = "";
    public const string GiteeClientSecret = "";
    public const string GiteeRedirectUri = "http://127.0.0.1:18320/oauth/gitee/callback";

    public const string SampleRepoOwner = "AevirtCN";
    public const string SampleRepoName = "WindGird-Features";
    public const string SampleRepoUrl = "https://github.com/AevirtCN/WindGird-Features";

    public static string ResolveGitHubClientId()
    {
        var env = Environment.GetEnvironmentVariable("WINDGIRD_GITHUB_CLIENT_ID");
        return string.IsNullOrWhiteSpace(env) ? GitHubClientId : env.Trim();
    }

    public static string ResolveGiteeClientId()
    {
        var env = Environment.GetEnvironmentVariable("WINDGIRD_GITEE_CLIENT_ID");
        return string.IsNullOrWhiteSpace(env) ? GiteeClientId : env.Trim();
    }

    public static string ResolveGiteeClientSecret()
    {
        var env = Environment.GetEnvironmentVariable("WINDGIRD_GITEE_CLIENT_SECRET");
        return string.IsNullOrWhiteSpace(env) ? GiteeClientSecret : env.Trim();
    }

    public static string ResolveGiteeRedirectUri() => GiteeRedirectUri;
}