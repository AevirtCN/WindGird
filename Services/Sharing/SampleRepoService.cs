using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using WindGird.UI.Models;

namespace WindGird.UI.Services.Sharing;

/// <summary>提交给样本库的单个样本上下文。</summary>
public sealed class SampleUploadContext
{
    public string FileName { get; set; } = "sample.bin";
    public byte[] Data { get; set; } = [];
    public string Sha256 { get; set; } = string.Empty;
    public string Verdict { get; set; } = "malicious";
    public double Score { get; set; }
    public double Threshold { get; set; }
    public string Note { get; set; } = string.Empty;
    public List<string> Tags { get; set; } = [];
    public string ModelName { get; set; } = string.Empty;
    public string SandboxVerdict { get; set; } = "none";
    public int SandboxScore { get; set; }
    public string SandboxSummary { get; set; } = string.Empty;
    public string OriginalPath { get; set; } = string.Empty;
    public DateTimeOffset DetectedAt { get; set; } = DateTimeOffset.Now;
    public string QuarantineId { get; set; } = string.Empty;
}

public sealed class SampleUploadResult
{
    public bool AlreadyExists { get; set; }
    public string PrUrl { get; set; } = string.Empty;
    public string SampleUrl { get; set; } = string.Empty;
    public string Branch { get; set; } = string.Empty;
    public string ForkFullName { get; set; } = string.Empty;
    public string Provider { get; set; } = string.Empty;
    public string SamplePath { get; set; } = string.Empty;
}

/// <summary>
/// 纯 REST 的样本提交流程（不依赖本机 git）：
/// 确认/创建 fork → 新建分支 → 提交样本文件 + meta.json → 向目标仓库提 PR。
/// GitHub 与 Gitee API v5 都支持。
/// </summary>
public static class SampleRepoService
{
    private static readonly HttpClient Http = CreateClient();

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("WindGird-Plus/1.0");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        return client;
    }

    public static async Task<SampleUploadResult> UploadAsync(
        string provider,
        SampleUploadContext ctx,
        Action<string>? status = null,
        CancellationToken ct = default)
    {
        var record = AccountStore.Get(provider)
                     ?? throw new InvalidOperationException($"尚未绑定 {OAuthService.ProviderName(provider)} 账户。");
        var token = await OAuthService.GetAccessTokenAsync(provider, ct);

        var owner = AppSettings.Current.SampleRepoOwner.Trim();
        var repo = AppSettings.Current.SampleRepoName.Trim();
        if (string.IsNullOrWhiteSpace(owner) || string.IsNullOrWhiteSpace(repo))
        {
            throw new InvalidOperationException("还没有配置目标样本库仓库（owner / repo）。");
        }

        var maxMb = Math.Clamp(AppSettings.Current.SampleMaxSizeMb, 1, 200);
        if (ctx.Data.Length == 0)
        {
            throw new InvalidOperationException("样本内容为空，无法上传。");
        }

        if (ctx.Data.LongLength > maxMb * 1024L * 1024L)
        {
            throw new InvalidOperationException(
                $"样本大小 {HistoryEntry.FormatSize(ctx.Data.LongLength)} 超过上限 {maxMb} MB，请到设置里调整或不要上传。");
        }

        var sha = ctx.Sha256;
        if (string.IsNullOrWhiteSpace(sha))
        {
            sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(ctx.Data)).ToLowerInvariant();
        }

        sha = sha.Trim().ToLowerInvariant();
        return string.Equals(provider, OAuthService.Gitee, StringComparison.OrdinalIgnoreCase)
            ? await UploadGiteeAsync(record, token, owner, repo, ctx, sha, status, ct)
            : await UploadGitHubAsync(record, token, owner, repo, ctx, sha, status, ct);
    }

    // ================= GitHub =================

    private static async Task<SampleUploadResult> UploadGitHubAsync(
        AccountRecord record,
        string token,
        string owner,
        string repo,
        SampleUploadContext ctx,
        string sha,
        Action<string>? status,
        CancellationToken ct)
    {
        const string api = "https://api.github.com";

        var repoInfo = await GetJsonAsync($"{api}/repos/{owner}/{repo}", token, ct);
        var defaultBranch = GetString(repoInfo, "default_branch", "master");
        var samplePath = BuildSamplePath(ctx.FileName, sha);

        status?.Invoke("检查样本库里是否已有这个哈希…");
        var existing = await TryGetAsync($"{api}/repos/{owner}/{repo}/contents/{EncodePath(samplePath + "/meta.json")}", token, ct);
        if (existing is not null)
        {
            var html = GetString(existing.Value.Root, "html_url");
            if (string.IsNullOrEmpty(html))
            {
                html = $"https://github.com/{owner}/{repo}/blob/{defaultBranch}/{samplePath}/meta.json";
            }

            return new SampleUploadResult
            {
                AlreadyExists = true,
                SampleUrl = html,
                Provider = OAuthService.GitHub,
                SamplePath = samplePath
            };
        }

        var sameOwner = string.Equals(record.Login, owner, StringComparison.OrdinalIgnoreCase);
        var forkOwner = record.Login;
        if (!sameOwner)
        {
            status?.Invoke($"准备 fork {owner}/{repo}…");
            var forkInfo = await TryGetAsync($"{api}/repos/{forkOwner}/{repo}", token, ct);
            if (forkInfo is null)
            {
                await SendJsonAsync(HttpMethod.Post, $"{api}/repos/{owner}/{repo}/forks", token, new { }, ct);
            }
        }

        var branch = BuildBranchName(sha);
        status?.Invoke("创建分支…");
        if (!sameOwner)
        {
            await WaitUntilRepoVisibleAsync($"{api}/repos/{forkOwner}/{repo}", token, status, ct);
        }

        var refJson = await GetJsonAsync(
            $"{api}/repos/{forkOwner}/{repo}/git/ref/heads/{Uri.EscapeDataString(defaultBranch)}", token, ct);
        var baseSha = refJson.GetProperty("object").GetProperty("sha").GetString()
                      ?? throw new InvalidOperationException("GitHub 没有返回基础分支的提交 SHA。");

        await SendJsonAsync(HttpMethod.Post, $"{api}/repos/{forkOwner}/{repo}/git/refs", token, new
        {
            @ref = "refs/heads/" + branch,
            sha = baseSha
        }, ct);

        var metadata = BuildMetadata(ctx, sha, record.Login);
        var metaJson = JsonSerializer.Serialize(metadata, new JsonSerializerOptions { WriteIndented = true });
        var metaBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(metaJson));

        status?.Invoke("提交样本文件…");
        await PutGitHubFileAsync(api, token, forkOwner, repo, samplePath + "/" + Sanitize(ctx.FileName), ctx.Data, branch,
            $"samples: add {Sanitize(ctx.FileName)} ({sha[..8]})", ct);

        status?.Invoke("提交样本元数据…");
        await PutGitHubFileAsync(api, token, forkOwner, repo, samplePath + "/meta.json",
            Encoding.UTF8.GetBytes(metaJson), branch, $"samples: add metadata for {sha[..8]}", ct);

        status?.Invoke("创建 Pull Request…");
        var head = sameOwner ? branch : $"{forkOwner}:{branch}";
        var pr = await SendJsonAsync(HttpMethod.Post, $"{api}/repos/{owner}/{repo}/pulls", token, new
        {
            title = $"样本提交：{Sanitize(ctx.FileName)} ({sha[..8]})",
            body = BuildPrBody(ctx, sha, record.Login, samplePath),
            head,
            @base = defaultBranch
        }, ct);

        var prUrl = GetString(pr, "html_url");
        AuditLog.Write("share", "github-pr", true, prUrl);
        return new SampleUploadResult
        {
            PrUrl = prUrl,
            Branch = branch,
            ForkFullName = $"{forkOwner}/{repo}",
            Provider = OAuthService.GitHub,
            SampleUrl = $"https://github.com/{forkOwner}/{repo}/blob/{branch}/{samplePath}/{Sanitize(ctx.FileName)}",
            SamplePath = samplePath
        };
    }

    private static async Task PutGitHubFileAsync(
        string api,
        string token,
        string owner,
        string repo,
        string path,
        byte[] content,
        string branch,
        string message,
        CancellationToken ct)
    {
        var body = new
        {
            message,
            content = Convert.ToBase64String(content),
            branch
        };

        await SendJsonAsync(HttpMethod.Put, $"{api}/repos/{owner}/{repo}/contents/{EncodePath(path)}", token, body, ct);
    }

    // ================= Gitee =================

    private static async Task<SampleUploadResult> UploadGiteeAsync(
        AccountRecord record,
        string token,
        string owner,
        string repo,
        SampleUploadContext ctx,
        string sha,
        Action<string>? status,
        CancellationToken ct)
    {
        const string api = "https://gitee.com/api/v5";

        var repoInfo = await GetJsonAsync($"{api}/repos/{owner}/{repo}?access_token={Uri.EscapeDataString(token)}", token, ct);
        var defaultBranch = GetString(repoInfo, "default_branch", "master");
        var samplePath = BuildSamplePath(ctx.FileName, sha);

        status?.Invoke("检查样本库里是否已有这个哈希…");
        var existing = await TryGetAsync(
            $"{api}/repos/{owner}/{repo}/contents/{EncodePath(samplePath + "/meta.json")}?access_token={Uri.EscapeDataString(token)}",
            token, ct);
        if (existing is not null)
        {
            var html = GetString(existing.Value.Root, "html_url");
            if (string.IsNullOrEmpty(html))
            {
                html = $"https://gitee.com/{owner}/{repo}/blob/{defaultBranch}/{samplePath}/meta.json";
            }

            return new SampleUploadResult
            {
                AlreadyExists = true,
                SampleUrl = html,
                Provider = OAuthService.Gitee,
                SamplePath = samplePath
            };
        }

        var sameOwner = string.Equals(record.Login, owner, StringComparison.OrdinalIgnoreCase);
        var forkOwner = record.Login;
        if (!sameOwner)
        {
            status?.Invoke($"准备 fork {owner}/{repo}…");
            var forkInfo = await TryGetAsync($"{api}/repos/{forkOwner}/{repo}?access_token={Uri.EscapeDataString(token)}", token, ct);
            if (forkInfo is null)
            {
                await SendFormAsync(HttpMethod.Post, $"{api}/repos/{owner}/{repo}/forks", new Dictionary<string, string>
                {
                    ["access_token"] = token
                }, ct);
            }

            await WaitUntilRepoVisibleAsync($"{api}/repos/{forkOwner}/{repo}?access_token={Uri.EscapeDataString(token)}",
                token, status, ct);
        }

        var branch = BuildBranchName(sha);
        status?.Invoke("创建分支…");
        await SendFormAsync(HttpMethod.Post, $"{api}/repos/{forkOwner}/{repo}/branches", new Dictionary<string, string>
        {
            ["access_token"] = token,
            ["refs"] = defaultBranch,
            ["branch_name"] = branch
        }, ct);

        var metadata = BuildMetadata(ctx, sha, record.Login);
        var metaJson = JsonSerializer.Serialize(metadata, new JsonSerializerOptions { WriteIndented = true });
        var fileName = Sanitize(ctx.FileName);

        status?.Invoke("提交样本文件…");
        await SendFormAsync(HttpMethod.Post, $"{api}/repos/{forkOwner}/{repo}/contents/{EncodePath(samplePath + "/" + fileName)}",
            new Dictionary<string, string>
            {
                ["access_token"] = token,
                ["content"] = Convert.ToBase64String(ctx.Data),
                ["message"] = $"samples: add {fileName} ({sha[..8]})",
                ["branch"] = branch
            }, ct);

        status?.Invoke("提交样本元数据…");
        await SendFormAsync(HttpMethod.Post, $"{api}/repos/{forkOwner}/{repo}/contents/{EncodePath(samplePath + "/meta.json")}",
            new Dictionary<string, string>
            {
                ["access_token"] = token,
                ["content"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(metaJson)),
                ["message"] = $"samples: add metadata for {sha[..8]}",
                ["branch"] = branch
            }, ct);

        status?.Invoke("创建 Pull Request…");
        var prBody = BuildPrBody(ctx, sha, record.Login, samplePath);
        string? prUrl = null;
        string? lastError = null;

        // Gitee 的 head 参数在部分版本里接受 "forkOwner:branch"，部分版本只接受分支名；两种都试一次
        var heads = sameOwner
            ? new[] { branch }
            : new[] { $"{forkOwner}:{branch}", branch };

        foreach (var head in heads)
        {
            try
            {
                var pr = await SendFormAsync(HttpMethod.Post, $"{api}/repos/{owner}/{repo}/pulls", new Dictionary<string, string>
                {
                    ["access_token"] = token,
                    ["title"] = $"样本提交：{fileName} ({sha[..8]})",
                    ["head"] = head,
                    ["base"] = defaultBranch,
                    ["body"] = prBody
                }, ct);
                prUrl = GetString(pr, "html_url");
                if (!string.IsNullOrEmpty(prUrl))
                {
                    break;
                }
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        if (string.IsNullOrEmpty(prUrl))
        {
            throw new InvalidOperationException("Gitee 创建 Pull Request 失败：" + (lastError ?? "接口没有返回链接"));
        }

        AuditLog.Write("share", "gitee-pr", true, prUrl);
        return new SampleUploadResult
        {
            PrUrl = prUrl,
            Branch = branch,
            ForkFullName = $"{forkOwner}/{repo}",
            Provider = OAuthService.Gitee,
            SampleUrl = $"https://gitee.com/{forkOwner}/{repo}/blob/{branch}/{samplePath}/{fileName}",
            SamplePath = samplePath
        };
    }

    // ================= 元数据 / 命名 =================

    private static object BuildMetadata(SampleUploadContext ctx, string sha, string submitter)
    {
        var fileName = Sanitize(ctx.FileName);
        return new
        {
            schema = 1,
            sha256 = sha,
            fileName,
            sizeBytes = ctx.Data.LongLength,
            verdict = ctx.Verdict,
            score = Math.Round(ctx.Score, 6),
            threshold = Math.Round(ctx.Threshold, 6),
            model = ctx.ModelName,
            tags = ctx.Tags,
            note = ctx.Note,
            sandbox = new
            {
                verdict = ctx.SandboxVerdict,
                score = ctx.SandboxScore,
                summary = ctx.SandboxSummary
            },
            detectedAt = ctx.DetectedAt.ToString("O"),
            submittedAt = DateTimeOffset.Now.ToString("O"),
            submitter,
            windgirdVersion = "1.0.0-beta",
            source = "windgird-plus"
        };
    }

    private static string BuildPrBody(SampleUploadContext ctx, string sha, string submitter, string samplePath)
    {
        return $"""
## WindGird 样本提交

- **文件**：`{Sanitize(ctx.FileName)}`
- **SHA-256**：`{sha}`
- **大小**：{HistoryEntry.FormatSize(ctx.Data.LongLength)}
- **判定**：{ctx.Verdict}（score {ctx.Score:0.000000}，阈值 {ctx.Threshold:0.000000}）
- **模型**：{ctx.ModelName}
- **沙箱**：{ctx.SandboxVerdict}（{ctx.SandboxScore} 分）
- **提交者**：@{submitter}
- **仓库路径**：`{samplePath}/`

{ctx.Note}

> 该 PR 由 WindGird Plus 客户端在用户确认后自动创建；样本文件原样上传，请谨慎处理。
""";
    }

    private static string BuildSamplePath(string fileName, string sha)
    {
        return $"samples/{sha[..2]}/{sha}";
    }

    private static string BuildBranchName(string sha)
    {
        return $"samples/{DateTime.Now:yyyyMMdd-HHmmss}-{sha[..8]}";
    }

    public static string Sanitize(string fileName)
    {
        var name = Path.GetFileName(fileName ?? string.Empty);
        if (string.IsNullOrWhiteSpace(name))
        {
            return "sample.bin";
        }

        foreach (var c in Path.GetInvalidFileNameChars())
        {
            name = name.Replace(c, '_');
        }

        name = name.Replace('/', '_').Replace('\\', '_').Trim();
        if (string.IsNullOrEmpty(name) || name is "." or "..")
        {
            return "sample.bin";
        }

        return name.Length > 120 ? name[..120] : name;
    }

    private static string EncodePath(string path)
    {
        return string.Join("/", path.Split('/').Select(Uri.EscapeDataString));
    }

    // ================= HTTP 工具 =================

    private static async Task<(JsonElement Root, string Raw)?> TryGetAsync(string url, string token, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await Http.SendAsync(request, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        if (!response.IsSuccessStatusCode)
        {
            // Gitee 某些版本对“文件不存在”返回 400/403 加错误码，而不是 404
            if (body.Contains("\"code\":404", StringComparison.Ordinal) ||
                body.Contains("Not Found", StringComparison.OrdinalIgnoreCase) && body.Contains("404", StringComparison.Ordinal))
            {
                return null;
            }

            throw new InvalidOperationException($"GET {url} 失败（{(int)response.StatusCode}）：{Truncate(body)}");
        }

        using var doc = JsonDocument.Parse(body);
        return (doc.RootElement.Clone(), body);
    }

    private static async Task<JsonElement> GetJsonAsync(string url, string token, CancellationToken ct)
    {
        var result = await TryGetAsync(url, token, ct);
        if (result is null)
        {
            throw new InvalidOperationException("接口返回 404：" + url);
        }

        return result.Value.Root;
    }

    private static async Task<JsonElement> SendJsonAsync(
        HttpMethod method,
        string url,
        string token,
        object payload,
        CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        using var response = await Http.SendAsync(request, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"{method} {url} 失败（{(int)response.StatusCode}）：{Truncate(body)}");
        }

        if (string.IsNullOrWhiteSpace(body))
        {
            return default;
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.Clone();
        }
        catch
        {
            return default;
        }
    }

    private static async Task<JsonElement> SendFormAsync(
        HttpMethod method,
        string url,
        Dictionary<string, string> form,
        CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Content = new FormUrlEncodedContent(form);
        using var response = await Http.SendAsync(request, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"{method} {url} 失败（{(int)response.StatusCode}）：{Truncate(body)}");
        }

        if (string.IsNullOrWhiteSpace(body))
        {
            return default;
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.Clone();
        }
        catch
        {
            return default;
        }
    }

    private static async Task WaitUntilRepoVisibleAsync(string url, string token, Action<string>? status, CancellationToken ct)
    {
        for (var i = 0; i < 20; i++)
        {
            if (await TryGetAsync(url, token, ct) is not null)
            {
                return;
            }

            status?.Invoke($"等待 fork 就绪…（{i + 1}/20）");
            await Task.Delay(TimeSpan.FromSeconds(3), ct);
        }

        throw new TimeoutException("等待 fork 仓库就绪超时，请稍后重试。");
    }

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

    private static string Truncate(string text, int max = 400) =>
        string.IsNullOrEmpty(text) ? "(空)" : text.Length <= max ? text : text[..max] + "…";
}