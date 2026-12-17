using System.Net;
using System.Net.Http.Headers;

namespace WindGird.UI.Services.Browser;

/// <summary>64 线程分段下载器：把浏览器链接预取到沙箱，支持 Range 时按 64 个并发区间下载。</summary>
public static class ParallelDownloader
{
    private static readonly HttpClient Http = CreateClient();

    private static HttpClient CreateClient()
    {
        var handler = new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = true
        };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(10) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("WindGird-Plus/1.1 BrowserGuard");
        return client;
    }

    public static async Task<long> DownloadAsync(string url, string destPath, int threads = 64, Action<double>? progress = null, CancellationToken ct = default)
    {
        threads = Math.Clamp(threads, 1, 64);
        Directory.CreateDirectory(Path.GetDirectoryName(destPath)!);

        // 先探测大小与 Range 支持：GET Range 0-0 比 HEAD 更常被 CDN/重定向支持
        long total = -1;
        var rangeSupported = false;
        try
        {
            using var probe = new HttpRequestMessage(HttpMethod.Get, url);
            probe.Headers.Range = new RangeHeaderValue(0, 0);
            using var resp = await Http.SendAsync(probe, HttpCompletionOption.ResponseHeadersRead, ct);
            if (resp.StatusCode == HttpStatusCode.PartialContent && resp.Content.Headers.ContentRange?.Length is long len && len > 0)
            {
                total = len;
                rangeSupported = true;
            }
            else if (resp.Content.Headers.ContentLength is long full && full > 0 && resp.StatusCode == HttpStatusCode.OK)
            {
                total = full;
            }
        }
        catch
        {
            // 探测失败走单线程流式兜底
        }

        if (!rangeSupported || total < 128 * 1024 || total > 512L * 1024 * 1024)
        {
            return await DownloadSingleAsync(url, destPath, progress, ct).ConfigureAwait(false);
        }

        var parts = new long[Math.Min(threads, (int)Math.Max(1, total / (64 * 1024)))];
        var chunk = total / parts.Length;
        var completed = 0L;
        using var gate = new SemaphoreSlim(threads, threads);
        var tasks = new List<Task>(parts.Length);

        for (var i = 0; i < parts.Length; i++)
        {
            var index = i;
            var start = index * chunk;
            var end = index == parts.Length - 1 ? total - 1 : start + chunk - 1;
            var partPath = destPath + $".part{index}";
            tasks.Add(Task.Run(async () =>
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    await DownloadRangeAsync(url, partPath, start, end, ct).ConfigureAwait(false);
                    var n = Interlocked.Add(ref completed, end - start + 1);
                    progress?.Invoke(total > 0 ? Math.Clamp((double)n / total, 0, 1) : 0);
                }
                finally
                {
                    gate.Release();
                }
            }, ct));
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);

        await using (var output = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20, true))
        {
            for (var i = 0; i < parts.Length; i++)
            {
                var partPath = destPath + $".part{i}";
                await using var input = new FileStream(partPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, true);
                await input.CopyToAsync(output, ct).ConfigureAwait(false);
                input.Close();
                try { File.Delete(partPath); } catch { }
            }
        }

        return new FileInfo(destPath).Length;
    }

    private static async Task DownloadRangeAsync(string url, string partPath, long start, long end, CancellationToken ct)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Range = new RangeHeaderValue(start, end);
                using var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                resp.EnsureSuccessStatusCode();
                await using var input = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using var output = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20, true);
                await input.CopyToAsync(output, ct).ConfigureAwait(false);
                return;
            }
            catch when (attempt < 2)
            {
                await Task.Delay(400 * (attempt + 1), ct).ConfigureAwait(false);
            }
        }
    }

    private static async Task<long> DownloadSingleAsync(string url, string destPath, Action<double>? progress, CancellationToken ct)
    {
        using var resp = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        var total = resp.Content.Headers.ContentLength ?? -1;
        await using var input = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var output = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20, true);
        var buffer = new byte[1 << 20];
        long done = 0;
        int read;
        while ((read = await input.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            await output.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            done += read;
            if (total > 0) progress?.Invoke(Math.Clamp((double)done / total, 0, 1));
        }
        return done;
    }
}