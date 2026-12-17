using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WindGird.UI.Services.Sharing;

public sealed record DeviceCodeInfo(
    string DeviceCode,
    string UserCode,
    string VerificationUri,
    string VerificationUriComplete,
    int ExpiresInSeconds,
    int IntervalSeconds);

/// <summary>
/// GitHub / Gitee 的 OAuth 授权与访问令牌回退。
/// - GitHub：Device Flow（只需 Client ID，不依赖浏览器回调）
/// - Gitee：Authorization Code + 本机 127.0.0.1 回路回调（需要 Client ID / Secret）
/// - 两者都支持直接粘贴 Personal Access Token
/// </summary>
public static class OAuthService
{
    public const string GitHub = "github";
    public const string Gitee = "gitee";

    private static readonly HttpClient Http = CreateClient();

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("WindGird-Plus/1.1");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        return client;
    }

    private static async Task<string> ReadBodyAsync(HttpResponseMessage response, CancellationToken ct)
    {
#if NETFRAMEWORK
        ct.ThrowIfCancellationRequested();
        return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
#else
        return await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
#endif
    }

    private static async Task<System.Net.Sockets.TcpClient> AcceptWithCancellationAsync(System.Net.Sockets.TcpListener listener, CancellationToken ct)
    {
#if NETFRAMEWORK
        using (ct.Register(() => { try { listener.Stop(); } catch { } }))
        {
            return await listener.AcceptTcpClientAsync().ConfigureAwait(false);
        }
#else
        return await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
#endif
    }

    public static string ProviderName(string provider) =>
        string.Equals(provider, Gitee, StringComparison.OrdinalIgnoreCase) ? "Gitee" : "GitHub";

    // ================= GitHub Device Flow =================

    public static async Task<DeviceCodeInfo> StartGitHubDeviceFlowAsync(string? clientId = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(clientId))
        {
            clientId = BuiltinOAuthConfig.ResolveGitHubClientId();
        }

        if (string.IsNullOrWhiteSpace(clientId))
        {
            throw new InvalidOperationException("内置 GitHub OAuth 应用尚未配置，请联系维护者在 BuiltinOAuthConfig 中填入 Client ID。");
        }

        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = clientId.Trim(),
            ["scope"] = "public_repo read:user"
        });

        using var response = await Http.PostAsync("https://github.com/login/device/code", content, ct);
        var body = await ReadBodyAsync(response, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"GitHub 设备码请求失败（{(int)response.StatusCode}）：{Truncate(body)}");
        }

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        if (root.TryGetProperty("error", out var err))
        {
            throw new InvalidOperationException("GitHub 设备码请求被拒绝：" + GetString(root, "error_description", err.GetString() ?? ""));
        }

        return new DeviceCodeInfo(
            GetString(root, "device_code"),
            GetString(root, "user_code"),
            GetString(root, "verification_uri", "https://github.com/login/device"),
            GetString(root, "verification_uri_complete"),
            GetInt(root, "expires_in", 900),
            Math.Max(1, GetInt(root, "interval", 5)));
    }

    public static async Task<AccountRecord> CompleteGitHubDeviceFlowAsync(
        string clientId,
        DeviceCodeInfo info,
        Action<string>? status,
        CancellationToken ct = default)
    {
        var interval = Math.Max(1, info.IntervalSeconds);
        var deadline = DateTimeOffset.Now.AddSeconds(Math.Max(30, info.ExpiresInSeconds));
        var first = true;

        while (DateTimeOffset.Now < deadline)
        {
            if (!first)
            {
                await Task.Delay(TimeSpan.FromSeconds(interval), ct);
            }

            first = false;

            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = clientId.Trim(),
                ["device_code"] = info.DeviceCode,
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code"
            });

            using var response = await Http.PostAsync("https://github.com/login/oauth/access_token", content, ct);
            var body = await ReadBodyAsync(response, ct);
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;

            if (root.TryGetProperty("access_token", out var tokenEl) &&
                tokenEl.ValueKind == JsonValueKind.String &&
                !string.IsNullOrWhiteSpace(tokenEl.GetString()))
            {
                var token = tokenEl.GetString()!;
                var profile = await GetGitHubUserAsync(token, ct);
                var record = new AccountRecord
                {
                    Provider = GitHub,
                    Login = profile.Login,
                    UserId = profile.Id,
                    DisplayName = profile.Name,
                    AccessToken = token,
                    ExpiresAt = DateTimeOffset.MaxValue,
                    Scopes = GetString(root, "scope"),
                    BoundAt = DateTimeOffset.Now
                };
                AccountStore.Set(record);
                AuditLog.Write("account", "github-device-bind", true, profile.Login);
                return record;
            }

            var error = GetString(root, "error");
            if (error == "authorization_pending")
            {
                status?.Invoke("等待在浏览器中确认授权…");
                continue;
            }

            if (error == "slow_down")
            {
                interval += 5;
                status?.Invoke("GitHub 要求降低轮询频率，继续等待…");
                continue;
            }

            if (error == "expired_token")
            {
                throw new InvalidOperationException("设备码已过期，请重新开始绑定。");
            }

            if (error == "access_denied")
            {
                throw new InvalidOperationException("你已拒绝 GitHub 授权。");
            }

            throw new InvalidOperationException("GitHub 授权失败：" + GetString(root, "error_description", error));
        }

        throw new TimeoutException("等待 GitHub 授权超时，请重新开始绑定。");
    }

    // ================= Gitee Authorization Code =================

    public static string BuildGiteeAuthorizeUrl(string clientId, string redirectUri, string state)
    {
        var q = new StringBuilder();
        q.Append("https://gitee.com/oauth/authorize?");
        q.Append("client_id=").Append(Uri.EscapeDataString(clientId.Trim()));
        q.Append("&redirect_uri=").Append(Uri.EscapeDataString(redirectUri.Trim()));
        q.Append("&response_type=code");
        q.Append("&scope=").Append(Uri.EscapeDataString("user_info projects"));
        q.Append("&state=").Append(Uri.EscapeDataString(state));
        return q.ToString();
    }

    /// <summary>启动本机回路监听并返回授权码。redirectUri 形如 http://127.0.0.1:18320/oauth/gitee/callback。</summary>
    public static async Task<string> WaitForGiteeAuthorizationCodeAsync(
        string redirectUri,
        string state,
        Action<string>? status,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri) ||
            !uri.IsLoopback ||
            string.IsNullOrEmpty(uri.Port.ToString()))
        {
            throw new InvalidOperationException("Gitee 回调地址必须是本机回环地址，例如 http://127.0.0.1:18320/oauth/gitee/callback");
        }

        var listener = new TcpListener(IPAddress.Loopback, uri.Port);
        listener.Start();

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromMinutes(4));

            while (!timeoutCts.IsCancellationRequested)
            {
                status?.Invoke("等待浏览器回调…");
                using var client = await AcceptWithCancellationAsync(listener, timeoutCts.Token);
                using var stream = client.GetStream();

                var requestLine = await ReadRequestLineAsync(stream, timeoutCts.Token);
                var path = ExtractPath(requestLine);
                var query = ParseQuery(path);
                var pathOnly = path.Split('?')[0];

                if (!pathOnly.Equals(uri.AbsolutePath, StringComparison.OrdinalIgnoreCase))
                {
                    await WriteResponseAsync(stream, 404, "未找到回调路径。", timeoutCts.Token);
                    continue;
                }

                if (query.TryGetValue("error", out var error))
                {
                    await WriteResponseAsync(stream, 200,
                        $"Gitee 授权失败：{WebUtility.HtmlEncode(error)}。可以关闭此页面。", timeoutCts.Token);
                    throw new InvalidOperationException("Gitee 授权被拒绝：" + error);
                }

                if (query.TryGetValue("state", out var returnedState) &&
                    !string.Equals(returnedState, state, StringComparison.Ordinal))
                {
                    await WriteResponseAsync(stream, 400, "state 校验失败，请重新绑定。", timeoutCts.Token);
                    throw new InvalidOperationException("Gitee 回调 state 不匹配，授权已中止。");
                }

                if (!query.TryGetValue("code", out var code) || string.IsNullOrWhiteSpace(code))
                {
                    await WriteResponseAsync(stream, 400, "回调里没有授权码。", timeoutCts.Token);
                    continue;
                }

                await WriteResponseAsync(stream, 200,
                    "<b>WindGird 已收到授权</b><br>可以关闭这个页面回到 WindGird。", timeoutCts.Token);
                return code;
            }

            throw new TimeoutException("等待 Gitee 授权回调超时，请重新开始绑定。");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException("等待 Gitee 授权回调超时，请重新开始绑定。");
        }
        finally
        {
            listener.Stop();
        }
    }

    public static async Task<AccountRecord> ExchangeGiteeCodeAsync(
        string? clientId,
        string? clientSecret,
        string? redirectUri,
        string code,
        CancellationToken ct = default)
    {
        clientId = string.IsNullOrWhiteSpace(clientId) ? BuiltinOAuthConfig.ResolveGiteeClientId() : clientId.Trim();
        clientSecret = string.IsNullOrWhiteSpace(clientSecret) ? BuiltinOAuthConfig.ResolveGiteeClientSecret() : clientSecret.Trim();
        redirectUri = string.IsNullOrWhiteSpace(redirectUri) ? BuiltinOAuthConfig.ResolveGiteeRedirectUri() : redirectUri.Trim();

        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
        {
            throw new InvalidOperationException("内置 Gitee OAuth 应用尚未配置，请联系维护者在 BuiltinOAuthConfig 中填入 Client ID / Client Secret。");
        }

        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["client_id"] = clientId.Trim(),
            ["client_secret"] = clientSecret.Trim(),
            ["redirect_uri"] = redirectUri.Trim()
        });

        using var response = await Http.PostAsync("https://gitee.com/oauth/token", content, ct);
        var body = await ReadBodyAsync(response, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Gitee 换取令牌失败（{(int)response.StatusCode}）：{Truncate(body)}");
        }

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var token = GetString(root, "access_token");
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException("Gitee 没有返回 access_token：" + Truncate(body));
        }

        var record = new AccountRecord
        {
            Provider = Gitee,
            AccessToken = token,
            RefreshToken = GetString(root, "refresh_token"),
            Scopes = GetString(root, "scope"),
            ExpiresAt = ComputeGiteeExpiry(root),
            BoundAt = DateTimeOffset.Now
        };

        var profile = await GetGiteeUserAsync(token, ct);
        record.Login = profile.Login;
        record.UserId = profile.Id;
        record.DisplayName = profile.Name;

        AccountStore.Set(record);
        AuditLog.Write("account", "gitee-oauth-bind", true, profile.Login);
        return record;
    }

    private static DateTimeOffset ComputeGiteeExpiry(JsonElement root)
    {
        var expiresIn = GetInt(root, "expires_in", 0);
        if (expiresIn <= 0)
        {
            return DateTimeOffset.MaxValue;
        }

        var created = GetLong(root, "created_at", 0);
        var start = created > 0
            ? DateTimeOffset.FromUnixTimeSeconds(created)
            : DateTimeOffset.Now;
        return start.AddSeconds(expiresIn);
    }

    // ================= 访问令牌（PAT）回退 =================

    public static async Task<AccountRecord> BindWithTokenAsync(string provider, string token, CancellationToken ct = default)
    {
        token = token.Trim();
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException("访问令牌不能为空。");
        }

        if (string.Equals(provider, Gitee, StringComparison.OrdinalIgnoreCase))
        {
            var profile = await GetGiteeUserAsync(token, ct);
            var record = new AccountRecord
            {
                Provider = Gitee,
                Login = profile.Login,
                UserId = profile.Id,
                DisplayName = profile.Name,
                AccessToken = token,
                ExpiresAt = DateTimeOffset.MaxValue,
                BoundAt = DateTimeOffset.Now
            };
            AccountStore.Set(record);
            AuditLog.Write("account", "gitee-pat-bind", true, profile.Login);
            return record;
        }
        else
        {
            var profile = await GetGitHubUserAsync(token, ct);
            var record = new AccountRecord
            {
                Provider = GitHub,
                Login = profile.Login,
                UserId = profile.Id,
                DisplayName = profile.Name,
                AccessToken = token,
                ExpiresAt = DateTimeOffset.MaxValue,
                BoundAt = DateTimeOffset.Now
            };
            AccountStore.Set(record);
            AuditLog.Write("account", "github-pat-bind", true, profile.Login);
            return record;
        }
    }

    // ================= 令牌有效性 =================

    /// <summary>返回可用的访问令牌；Gitee 过期时自动用 refresh_token 续期。</summary>
    public static async Task<string> GetAccessTokenAsync(string provider, CancellationToken ct = default)
    {
        var record = AccountStore.Get(provider)
                     ?? throw new InvalidOperationException($"尚未绑定 {ProviderName(provider)} 账户。请到“设置 → 样本共享与账户”完成绑定。");

        if (!record.IsExpired)
        {
            return record.AccessToken;
        }

        if (string.Equals(provider, Gitee, StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(record.RefreshToken))
        {
            var giteeClientId = BuiltinOAuthConfig.ResolveGiteeClientId();
            var giteeSecret = BuiltinOAuthConfig.ResolveGiteeClientSecret();
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = record.RefreshToken,
                ["client_id"] = giteeClientId,
                ["client_secret"] = giteeSecret,
                ["scope"] = "user_info projects"
            });

            using var response = await Http.PostAsync("https://gitee.com/oauth/token", content, ct);
            var body = await ReadBodyAsync(response, ct);
            if (response.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement;
                var token = GetString(root, "access_token");
                if (!string.IsNullOrWhiteSpace(token))
                {
                    record.AccessToken = token;
                    var newRefresh = GetString(root, "refresh_token");
                    if (!string.IsNullOrWhiteSpace(newRefresh))
                    {
                        record.RefreshToken = newRefresh;
                    }

                    record.ExpiresAt = ComputeGiteeExpiry(root);
                    AccountStore.Set(record);
                    return token;
                }
            }

            AuditLog.Write("account", "gitee-refresh", false, Truncate(body));
        }

        throw new InvalidOperationException($"{ProviderName(provider)} 授权已过期，请重新绑定。");
    }

    // ================= 用户资料 =================

    private static async Task<(string Login, string Id, string Name)> GetGitHubUserAsync(string token, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.github.com/user");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await Http.SendAsync(request, ct);
        var body = await ReadBodyAsync(response, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"GitHub 令牌无效或权限不足（{(int)response.StatusCode}）：{Truncate(body)}");
        }

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var login = GetString(root, "login");
        if (string.IsNullOrWhiteSpace(login))
        {
            throw new InvalidOperationException("GitHub 没有返回登录名。");
        }

        var id = root.TryGetProperty("id", out var idEl) ? idEl.ToString() : string.Empty;
        return (login, id, GetString(root, "name", login));
    }

    private static async Task<(string Login, string Id, string Name)> GetGiteeUserAsync(string token, CancellationToken ct)
    {
        var url = "https://gitee.com/api/v5/user?access_token=" + Uri.EscapeDataString(token);
        using var response = await Http.GetAsync(url, ct);
        var body = await ReadBodyAsync(response, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Gitee 令牌无效或权限不足（{(int)response.StatusCode}）：{Truncate(body)}");
        }

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var login = GetString(root, "login");
        if (string.IsNullOrWhiteSpace(login))
        {
            throw new InvalidOperationException("Gitee 没有返回登录名。");
        }

        var id = root.TryGetProperty("id", out var idEl) ? idEl.ToString() : string.Empty;
        return (login, id, GetString(root, "name", login));
    }

    /// <summary>打开系统默认浏览器；失败不抛出。</summary>
    public static void OpenBrowser(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch
        {
            // 浏览器打不开时界面仍会显示网址，用户可手动复制
        }
    }

    // ================= 工具 =================

    private static string GetString(JsonElement obj, string name, string fallback = "")
    {
        if (obj.ValueKind == JsonValueKind.Object &&
            obj.TryGetProperty(name, out var el) &&
            el.ValueKind == JsonValueKind.String)
        {
            return el.GetString() ?? fallback;
        }

        return fallback;
    }

    private static int GetInt(JsonElement obj, string name, int fallback)
    {
        if (obj.ValueKind == JsonValueKind.Object &&
            obj.TryGetProperty(name, out var el))
        {
            if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var v))
            {
                return v;
            }

            if (el.ValueKind == JsonValueKind.String && int.TryParse(el.GetString(), out var s))
            {
                return s;
            }
        }

        return fallback;
    }

    private static long GetLong(JsonElement obj, string name, long fallback)
    {
        if (obj.ValueKind == JsonValueKind.Object &&
            obj.TryGetProperty(name, out var el))
        {
            if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out var v))
            {
                return v;
            }

            if (el.ValueKind == JsonValueKind.String && long.TryParse(el.GetString(), out var s))
            {
                return s;
            }
        }

        return fallback;
    }

    private static string Truncate(string text, int max = 300) =>
        string.IsNullOrEmpty(text) ? "(空)" : text.Length <= max ? text : text.Substring(0, max) + "…";

    private static async Task<string> ReadRequestLineAsync(NetworkStream stream, CancellationToken ct)
    {
        var buffer = new byte[8192];
        var sb = new StringBuilder();
        var total = 0;

        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer, total, buffer.Length - total, ct);
            if (read <= 0)
            {
                break;
            }

            total += read;
            sb.Append(Encoding.ASCII.GetString(buffer, total - read, read));
            if (sb.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal) >= 0 ||
                sb.ToString().IndexOf("\n\n", StringComparison.Ordinal) >= 0)
            {
                break;
            }
        }

        var all = sb.ToString();
        var lineEnd = all.IndexOf('\n');
        var line = lineEnd >= 0 ? all.Substring(0, lineEnd).Trim() : all.Trim();
        return line;
    }

    private static string ExtractPath(string requestLine)
    {
        // GET /oauth/gitee/callback?code=xxx&state=yyy HTTP/1.1
        var parts = requestLine.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 ? parts[1] : "/";
    }

    private static Dictionary<string, string> ParseQuery(string pathAndQuery)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var qIndex = pathAndQuery.IndexOf('?');
        if (qIndex < 0)
        {
            return result;
        }

        var query = pathAndQuery.Substring(qIndex + 1);
        foreach (var pair in query.Split(new[] { '&' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            var key = eq >= 0 ? pair.Substring(0, eq) : pair;
            var value = eq >= 0 ? pair.Substring(eq + 1) : string.Empty;
            result[Uri.UnescapeDataString(key.Replace('+', ' '))] =
                Uri.UnescapeDataString(value.Replace('+', ' '));
        }

        return result;
    }

    private static async Task WriteResponseAsync(NetworkStream stream, int status, string html, CancellationToken ct)
    {
        var page = "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
                   + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                   + "<title>WindGird OAuth</title>"
                   + "<style>body{font-family:'Segoe UI','Microsoft YaHei UI',sans-serif;background:#f5f8fc;color:#1d2733;"
                   + "display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px}"
                   + ".card{background:#fff;border:1px solid #dce6f2;border-radius:14px;padding:28px 32px;max-width:420px;"
                   + "box-shadow:0 12px 30px rgba(30,60,90,.08);line-height:1.7;font-size:14px}"
                   + "h1{font-size:17px;margin:0 0 8px}small{color:#7b8998}</style></head><body>"
                   + "<div class=\"card\"><h1>WindGird</h1><div>" + html + "</div>"
                   + "<p><small>授权窗口由 WindGird 本机启动，可以安全关闭。</small></p></div></body></html>";
        var bytes = Encoding.UTF8.GetBytes(page);
        var header = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {(status == 200 ? "OK" : "Bad Request")}\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            "Connection: close\r\n" +
            $"Content-Length: {bytes.Length}\r\n\r\n");

        await stream.WriteAsync(header, 0, header.Length, ct);
        await stream.WriteAsync(bytes, 0, bytes.Length, ct);
        await stream.FlushAsync();
    }
}