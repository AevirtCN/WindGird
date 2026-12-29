using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using WindGird.UI.Services.Security;

namespace WindGird.UI.Services;

/// <summary>远端 Release 中可用于 OTA 的版本与标准版安装包信息。</summary>
public sealed class UpdateRelease
{
    public Version Version { get; init; } = new(0, 0, 0, 0);
    public string Tag { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Notes { get; init; } = string.Empty;
    public string HtmlUrl { get; init; } = string.Empty;
    public string FileName { get; init; } = string.Empty;
    public string DownloadUrl { get; init; } = string.Empty;
    public long Size { get; init; }
    public string Source { get; init; } = string.Empty;

    public string VersionText => Version.Major + "." + Version.Minor + "." + Version.Build;
}

public sealed class UpdateCheckResult
{
    public Version CurrentVersion { get; init; } = new(0, 0, 0, 0);
    public UpdateRelease? Release { get; init; }
    public string Source { get; init; } = string.Empty;
    public bool HasUpdate => Release is not null && Release.Version > CurrentVersion;
}

public sealed record UpdateDownloadProgress(long Downloaded, long Total, double Percent, string Phase);

/// <summary>
/// 客户端 OTA 热更新：
/// 1) 从 Gitee（优先）/ GitHub Release 列表里挑出比当前客户端更新的最高版本；
/// 2) 只选择标准版 WindGird Plus 安装包，不碰 For Development 版本；
/// 3) 下载到 %LOCALAPPDATA%\WindGird\Updates，校验体积与 WindGird 钉死证书的 Authenticode 签名；
/// 4) 以管理员权限启动单文件安装包的 --silent 模式覆盖当前安装目录，安装完成后自动重启。
/// 整个流程不会下载未经签名认证的可执行文件。
/// 更新策略（AppSettings.UpdateMode）：
///   auto   = 自动检查 + 自动下载 + 校验签名后自动安装（默认）；
///   prompt = 自动检查 + 后台自动下载，校验通过后提示用户点击安装；
///   off    = 不自动检查（设置页仍可手动检查/安装）。
/// </summary>
public static class UpdateService
{
    private const string GiteeReleasesUrl = "https://gitee.com/api/v5/repos/aevirtcn/windgird/releases?per_page=100";
    private const string GitHubReleasesUrl = "https://api.github.com/repos/AevirtCN/WindGird/releases?per_page=100";
    private const string UserAgent = "WindGird-OTA";

    public const string ModeAuto = "auto";
    public const string ModePrompt = "prompt";
    public const string ModeOff = "off";

    private static readonly HttpClient Http = CreateHttpClient();

    public static Version CurrentVersion
    {
        get
        {
            var v = typeof(UpdateService).Assembly.GetName().Version ?? new Version(1, 0, 0, 0);
            return Normalize(v);
        }
    }

    public static string CurrentVersionText => CurrentVersion.Major + "." + CurrentVersion.Minor + "." + CurrentVersion.Build;

    public static string UpdatesDirectory => Path.Combine(AppSettings.DataDirectory, "Updates");

    public static string CurrentMode
    {
        get
        {
            var mode = (AppSettings.Current.UpdateMode ?? ModeAuto).Trim().ToLowerInvariant();
            return mode is ModeAuto or ModePrompt or ModeOff ? mode : ModeAuto;
        }
    }

    /// <summary>V1.3.4：OTA 后台检查间隔，默认 5 分钟（配置非法时回退到 5 分钟）。</summary>
    public static TimeSpan CheckInterval
    {
        get
        {
            var minutes = AppSettings.Current.UpdateCheckIntervalMinutes;
            if (minutes < 1 || minutes > 1440) minutes = 5;
            return TimeSpan.FromMinutes(minutes);
        }
    }

    /// <summary>启动时是否应该自动检查更新。</summary>
    public static bool AutoCheckEnabled => CurrentMode != ModeOff;

    /// <summary>启动时是否应该自动安装（无需用户点击）。</summary>
    public static bool AutoInstallEnabled => CurrentMode == ModeAuto;

    /// <summary>自动下载后是否只提示用户安装。</summary>
    public static bool AutoDownloadPromptEnabled => CurrentMode == ModePrompt;

    private static string AutoStatePath => Path.Combine(UpdatesDirectory, "auto-state.txt");

    /// <summary>同一版本在冷却时间内不重复自动安装/弹窗，避免 UAC 被取消后每次启动都弹。</summary>
    public static bool ShouldThrottleAuto(string version, string action, TimeSpan cooldown)
    {
        try
        {
            if (!File.Exists(AutoStatePath))
            {
                return false;
            }

            var text = File.ReadAllText(AutoStatePath).Trim();
            var parts = text.Split('|');
            if (parts.Length == 3 &&
                string.Equals(parts[0], version, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(parts[1], action, StringComparison.OrdinalIgnoreCase) &&
                DateTimeOffset.TryParse(parts[2], out var when))
            {
                return DateTimeOffset.UtcNow - when < cooldown;
            }
        }
        catch
        {
            // 读状态失败不影响更新
        }

        return false;
    }

    public static void MarkAutoAction(string version, string action)
    {
        try
        {
            Directory.CreateDirectory(UpdatesDirectory);
            File.WriteAllText(AutoStatePath, $"{version}|{action}|{DateTimeOffset.UtcNow:o}");
        }
        catch
        {
            // 状态记录失败不影响更新
        }
    }

    private static HttpClient CreateHttpClient()
    {
        var handler = new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = true
        };
        var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMinutes(30)
        };
        return client;
    }

    private static Version Normalize(Version v)
    {
        return new Version(
            Math.Max(v.Major, 0),
            Math.Max(v.Minor, 0),
            Math.Max(v.Build, 0),
            Math.Max(v.Revision, 0));
    }

    private static Version? ParseTagVersion(string? tag)
    {
        if (string.IsNullOrWhiteSpace(tag))
        {
            return null;
        }

        var text = tag.Trim();
        if (text.StartsWith("v", StringComparison.OrdinalIgnoreCase))
        {
            text = text[1..];
        }

        var cut = text.IndexOfAny(new[] { '-', '+', ' ' });
        if (cut >= 0)
        {
            text = text[..cut];
        }

        if (!Version.TryParse(text, out var parsed))
        {
            return null;
        }

        return Normalize(parsed);
    }

    /// <summary>检查是否有新版本。网络或接口失败时抛出异常，由界面决定是否提示。</summary>
    public static async Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken = default)
    {
        Exception? lastError = null;
        UpdateRelease? bestOverall = null;
        var bestSource = string.Empty;
        var anySourceSucceeded = false;

        // 同时检查 Gitee 与 GitHub，取两边可用版本中最高的一个；
        // 不能只看 Gitee：如果 Gitee 同步延迟或某次发布缺失，客户端会误判“已是最新”。
        foreach (var (source, url) in new[]
                 {
                     ("Gitee", GiteeReleasesUrl),
                     ("GitHub", GitHubReleasesUrl)
                 })
        {
            try
            {
                var releases = await FetchReleasesAsync(url, source, cancellationToken).ConfigureAwait(false);
                anySourceSucceeded = true;
                foreach (var release in releases)
                {
                    if (release.Version <= CurrentVersion)
                    {
                        continue;
                    }

                    if (bestOverall is null || release.Version > bestOverall.Version)
                    {
                        bestOverall = release;
                        bestSource = source;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastError = ex;
            }
        }

        if (!anySourceSucceeded)
        {
            throw new InvalidOperationException("无法连接更新服务器，请检查网络后重试。", lastError);
        }

        return new UpdateCheckResult
        {
            CurrentVersion = CurrentVersion,
            Release = bestOverall,
            Source = bestSource
        };
    }

    private static async Task<List<UpdateRelease>> FetchReleasesAsync(string url, string source, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.UserAgent.ParseAdd(UserAgent + "/" + CurrentVersionText);
        request.Headers.Accept.ParseAdd("application/json");

        using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"{(int)response.StatusCode} {response.ReasonPhrase}");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException("更新接口返回的不是 Release 列表。");
        }

        var list = new List<UpdateRelease>();
        foreach (var item in doc.RootElement.EnumerateArray())
        {
            var tag = GetString(item, "tag_name");
            var version = ParseTagVersion(tag);
            if (version is null)
            {
                continue;
            }

            string? assetName = null;
            string? assetUrl = null;
            long assetSize = 0;

            if (item.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assets.EnumerateArray())
                {
                    var name = GetString(asset, "name");
                    var download = GetString(asset, "browser_download_url");
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(download))
                    {
                        continue;
                    }

                    // 只接受标准版安装包：排除 For Development、源码压缩包和其它附件。
                    if (!name.StartsWith("WindGirdPlusSetup", StringComparison.OrdinalIgnoreCase) ||
                        name.Contains("Development", StringComparison.OrdinalIgnoreCase) ||
                        !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    assetName = name;
                    assetUrl = download;
                    if (asset.TryGetProperty("size", out var sizeElement) && sizeElement.TryGetInt64(out var size))
                    {
                        assetSize = size;
                    }

                    if (!string.IsNullOrWhiteSpace(tag) &&
                        name.Contains(tag, StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                }
            }

            if (assetName is null || assetUrl is null)
            {
                continue;
            }

            list.Add(new UpdateRelease
            {
                Version = version,
                Tag = tag ?? string.Empty,
                Name = GetString(item, "name"),
                Notes = GetString(item, "body"),
                HtmlUrl = GetString(item, "html_url"),
                FileName = assetName,
                DownloadUrl = assetUrl,
                Size = assetSize,
                Source = source
            });
        }

        return list;
    }

    private static string GetString(JsonElement element, string property)
    {
        return element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;
    }

    private static bool IsAllowedHost(string host)
    {
        return host.Equals("gitee.com", StringComparison.OrdinalIgnoreCase)
               || host.EndsWith(".gitee.com", StringComparison.OrdinalIgnoreCase)
               || host.Equals("github.com", StringComparison.OrdinalIgnoreCase)
               || host.EndsWith(".github.com", StringComparison.OrdinalIgnoreCase)
               || host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// 下载更新包并完成体积 + Authenticode 签名校验。返回本地 exe 的完整路径。
    /// 校验失败会删除下载文件并抛出异常，绝不让未验证的二进制进入安装流程。
    /// </summary>
    public static async Task<string> DownloadAsync(
        UpdateRelease release,
        IProgress<UpdateDownloadProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(release.DownloadUrl, UriKind.Absolute, out var uri) ||
            !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !IsAllowedHost(uri.Host))
        {
            throw new InvalidOperationException("更新下载地址不是受信任的 HTTPS 域名：" + release.DownloadUrl);
        }

        var fileName = Path.GetFileName(release.FileName);
        if (string.IsNullOrWhiteSpace(fileName) ||
            !fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("更新附件文件名无效。");
        }

        Directory.CreateDirectory(UpdatesDirectory);
        var finalPath = Path.Combine(UpdatesDirectory, fileName);
        var partPath = finalPath + ".part";

        // 同一个版本上次已经下载并通过钉死证书校验：直接复用，避免每次启动重复下载 ~90MB。
        try
        {
            if (File.Exists(finalPath) &&
                (release.Size <= 0 || new FileInfo(finalPath).Length == release.Size))
            {
                var cached = AuthenticodeTrust.Describe(finalPath, AppSettings.Current.TrustedPublisherThumbprint);
                if (cached.Signed && cached.Pinned)
                {
                    var length = new FileInfo(finalPath).Length;
                    progress?.Report(new UpdateDownloadProgress(length, length, 100, "已复用已校验的更新包"));
                    return finalPath;
                }
            }
        }
        catch
        {
            // 缓存损坏则重新下载
        }

        try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }

        long total = release.Size;
        long downloaded = 0;
        progress?.Report(new UpdateDownloadProgress(0, total, 0, "正在连接更新服务器"));

        using (var request = new HttpRequestMessage(HttpMethod.Get, uri))
        {
            request.Headers.UserAgent.ParseAdd(UserAgent + "/" + CurrentVersionText);
            using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            if (response.Content.Headers.ContentLength is { } length && length > 0)
            {
                total = length;
            }

            await using var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using var target = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
            var buffer = new byte[81920];
            int read;
            while ((read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                downloaded += read;
                var percent = total > 0 ? Math.Min(99.9, downloaded * 100.0 / total) : 0;
                progress?.Report(new UpdateDownloadProgress(downloaded, total, percent, "正在下载更新包"));
            }
        }

        cancellationToken.ThrowIfCancellationRequested();

        if (downloaded < 1024 * 1024)
        {
            try { File.Delete(partPath); } catch { }
            throw new InvalidDataException($"更新包体积异常（仅 {downloaded} 字节），已取消。");
        }

        if (release.Size > 0 && downloaded != release.Size)
        {
            try { File.Delete(partPath); } catch { }
            throw new InvalidDataException($"更新包大小不一致（期望 {release.Size}，实际 {downloaded}），已取消。");
        }

        File.Move(partPath, finalPath, overwrite: true);

        progress?.Report(new UpdateDownloadProgress(downloaded, total, 99.9, "正在校验更新包签名"));
        var pin = AppSettings.Current.TrustedPublisherThumbprint;
        var described = AuthenticodeTrust.Describe(finalPath, pin);
        if (!described.Signed || !described.Pinned)
        {
            try { File.Delete(finalPath); } catch { }
            AuditLog.Write("update", "verify-failed", false,
                $"version={release.VersionText} signed={described.Signed} pinned={described.Pinned}");
            throw new InvalidDataException("更新包签名校验失败：不是由 WindGird 发布证书签发的有效安装包，已删除下载文件。");
        }

        AuditLog.Write("update", "downloaded", true,
            $"version={release.VersionText} file={fileName} bytes={downloaded} signer={described.Subject} thumb={described.Thumbprint}");
        progress?.Report(new UpdateDownloadProgress(downloaded, total, 100, "签名校验通过"));
        return finalPath;
    }

    /// <summary>
    /// 启动已通过签名校验的安装包：--silent 静默覆盖当前目录，安装完成后自动拉起新版本。
    /// 会触发 UAC 提权；用户取消授权时抛出 Win32Exception（NativeErrorCode=1223）。
    /// </summary>
    public static void ApplyUpdate(string installerPath)
    {
        if (!File.Exists(installerPath))
        {
            throw new FileNotFoundException("更新包不存在。", installerPath);
        }

        var described = AuthenticodeTrust.Describe(installerPath, AppSettings.Current.TrustedPublisherThumbprint);
        if (!described.Signed || !described.Pinned)
        {
            throw new InvalidDataException("更新包签名校验未通过，拒绝执行。");
        }

        var targetDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var psi = new ProcessStartInfo
        {
            FileName = installerPath,
            Arguments = $"--silent --install-mode update --dir \"{targetDir}\" --launch",
            WorkingDirectory = Path.GetDirectoryName(installerPath) ?? Path.GetTempPath(),
            UseShellExecute = true,
            Verb = "runas"
        };

        AuditLog.Write("update", "apply", true, $"installer={Path.GetFileName(installerPath)} target={targetDir}");
        var process = Process.Start(psi);
        if (process is null)
        {
            throw new InvalidOperationException("无法启动更新安装程序。");
        }
    }
}