using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Http;

namespace WindGird.UI.Services;

/// <summary>
/// OTA 更新包下载器（内置 aria2 风格的分段并行下载）：
/// - 支持 Range 的线路使用 16 个并发连接，把文件切成 64 段并行下载；
/// - 每一段、以及每一次连接都无限重试，失败后固定等待 1 秒再重连，断点续传；
/// - 若线路服务器忽略 Range（例如 Gitee 目前的附件 CDN 总是返回 200 全量流），
///   自动退回单连接流式下载，同样无限重试、失败后 1 秒重连；
/// - 所有下载先写入 .part，全部完成并校验体积后才交给上层做签名校验。
/// </summary>
public static class SegmentedDownloader
{
    public const int Connections = 16;
    public const int Segments = 64;
    private const int BufferSize = 256 * 1024;
    private const int IdleTimeoutSeconds = 30;
    private const int ProbeTimeoutSeconds = 20;

    private static readonly HttpClient Http = CreateHttpClient();

    private static HttpClient CreateHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 12,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            MaxConnectionsPerServer = Connections + 8,
            UseCookies = false
        };
        return new HttpClient(handler)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    private sealed class RangeNotSupportedException : Exception
    {
        public RangeNotSupportedException() : base("server ignored Range request") { }
    }

    /// <summary>下载到 destinationPath（调用方负责移动/覆盖最终文件）。返回总字节数。</summary>
    public static async Task<long> DownloadAsync(
        Uri uri,
        string destinationPath,
        long expectedTotal,
        string userAgent,
        Action<long, long, string>? onProgress,
        CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        onProgress?.Invoke(0, Math.Max(0, expectedTotal), "正在连接更新服务器");
        var (total, supportsRanges) = await ProbeAsync(uri, expectedTotal, userAgent, onProgress, cancellationToken)
            .ConfigureAwait(false);

        if (supportsRanges && total > 0)
        {
            try
            {
                await DownloadSegmentedAsync(uri, destinationPath, total, userAgent, onProgress, cancellationToken)
                    .ConfigureAwait(false);
                return total;
            }
            catch (RangeNotSupportedException)
            {
                // 服务器中途不认 Range（比如线路从支持切到不支持），清理掉半成品后走单连接。
                try { if (File.Exists(destinationPath)) File.Delete(destinationPath); } catch { }
                onProgress?.Invoke(0, total, "线路不支持分段，已自动切换单连接下载");
            }
        }

        await DownloadSingleStreamAsync(uri, destinationPath, total > 0 ? total : expectedTotal, userAgent, onProgress, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            return new FileInfo(destinationPath).Length;
        }
        catch
        {
            return total;
        }
    }

    private static async Task<(long Total, bool SupportsRanges)> ProbeAsync(
        Uri uri,
        long expectedTotal,
        string userAgent,
        Action<long, long, string>? onProgress,
        CancellationToken cancellationToken)
    {
        var attempt = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            attempt++;
            try
            {
                using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                attemptCts.CancelAfter(TimeSpan.FromSeconds(ProbeTimeoutSeconds));
                using var request = CreateRequest(uri, userAgent);
                request.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(0, 0);

                using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attemptCts.Token)
                    .ConfigureAwait(false);

                if (response.StatusCode == HttpStatusCode.PartialContent)
                {
                    var length = response.Content.Headers.ContentRange?.Length;
                    if (length is > 0)
                    {
                        return (length.Value, true);
                    }

                    if (expectedTotal > 0)
                    {
                        return (expectedTotal, true);
                    }

                    // 极少数服务器返回 206 但 Content-Range 不带总长度，改用响应 Content-Length + expected。
                    return (expectedTotal, true);
                }

                if (response.StatusCode == HttpStatusCode.OK)
                {
                    var length = response.Content.Headers.ContentLength ?? expectedTotal;
                    if (length > 0)
                    {
                        return (length, false);
                    }
                }
                else if (response.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable)
                {
                    // 416 的 Content-Range 形如 bytes */93989392，说明服务器支持 Range。
                    var length = response.Content.Headers.ContentRange?.Length;
                    if (length is > 0)
                    {
                        return (length.Value, true);
                    }
                }

                throw new HttpRequestException($"探测下载通道失败：{(int)response.StatusCode} {response.ReasonPhrase}");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                onProgress?.Invoke(0, Math.Max(0, expectedTotal), $"连接更新服务器失败（第 {attempt} 次），1 秒后自动重连…");
                await Task.Delay(1000, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static async Task DownloadSegmentedAsync(
        Uri uri,
        string partPath,
        long total,
        string userAgent,
        Action<long, long, string>? onProgress,
        CancellationToken cancellationToken)
    {
        // 提前把 .part 文件撑到最终大小，多个连接各自 seek 写入自己的区间，不再额外合并一遍 90MB 文件。
        try
        {
            using var init = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.ReadWrite,
                4096, FileOptions.Asynchronous);
            init.SetLength(total);
        }
        catch
        {
            try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }
            throw;
        }

        // 大文件切成 64 段；小于 4MB 的包减少份数，避免每段只有几 KB 的空转。
        var pieceCount = (int)Math.Min(Segments, Math.Max(1, total / (256 * 1024)));
        var baseSize = total / pieceCount;
        var remainder = total % pieceCount;

        var downloaded = 0L;
        var lastReportTicks = 0L;
        var phase = $"正在下载更新包（{Connections} 连接 · {pieceCount} 分段）";

        void Report(bool force)
        {
            var now = Environment.TickCount64;
            var last = Interlocked.Read(ref lastReportTicks);
            if (!force && now - last < 100)
            {
                return;
            }
            if (Interlocked.Exchange(ref lastReportTicks, now) == last)
            {
                onProgress?.Invoke(Interlocked.Read(ref downloaded), total, phase);
            }
        }

        using var downloadCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var gate = new SemaphoreSlim(Connections, Connections);
        var rangeUnsupported = 0;

        async Task RunPieceAsync(long start, long end)
        {
            var pos = start;
            while (pos <= end)
            {
                downloadCts.Token.ThrowIfCancellationRequested();
                await gate.WaitAsync(downloadCts.Token).ConfigureAwait(false);
                try
                {
                    // 每次尝试都新建空闲超时 CTS：一次超时取消后，下一次重试必须是全新的 token。
                    using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(downloadCts.Token);
                    pos = await DownloadPieceOnceAsync(uri, partPath, pos, end, total, userAgent, idleCts,
                        n => Interlocked.Add(ref downloaded, n), onProgress, Report, cancellationToken).ConfigureAwait(false);
                    if (pos <= end)
                    {
                        // 下载过程中连接被提前关闭，但已写入的部分保留下来，下一轮从 pos 续传。
                        throw new IOException("连接提前结束，将从断点续传。");
                    }
                }
                catch (RangeNotSupportedException)
                {
                    Interlocked.Exchange(ref rangeUnsupported, 1);
                    try { downloadCts.Cancel(); } catch { }
                    throw;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException) when (rangeUnsupported == 1)
                {
                    throw new RangeNotSupportedException();
                }
                catch
                {
                    phase = "下载连接中断，1 秒后自动重连…";
                    Report(true);
                    try
                    {
                        await Task.Delay(1000, downloadCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (rangeUnsupported == 1)
                    {
                        throw new RangeNotSupportedException();
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                }
                finally
                {
                    try { gate.Release(); } catch { }
                }
            }
        }

        var tasks = new List<Task>(pieceCount);
        var cursor = 0L;
        for (var i = 0; i < pieceCount; i++)
        {
            var size = baseSize + (i < remainder ? 1 : 0);
            var start = cursor;
            var end = cursor + size - 1;
            cursor += size;
            tasks.Add(Task.Run(() => RunPieceAsync(start, end), CancellationToken.None));
        }

        try
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (rangeUnsupported == 1)
        {
            throw new RangeNotSupportedException();
        }

        cancellationToken.ThrowIfCancellationRequested();

        var length = new FileInfo(partPath).Length;
        if (length != total)
        {
            throw new InvalidDataException($"分段下载大小不一致（期望 {total}，实际 {length}）。");
        }

        onProgress?.Invoke(total, total, "分段下载完成，准备校验更新包…");
    }

    private static async Task<long> DownloadPieceOnceAsync(
        Uri uri,
        string partPath,
        long pos,
        long end,
        long total,
        string userAgent,
        CancellationTokenSource idleCts,
        Action<int> addDownloaded,
        Action<long, long, string>? onProgress,
        Action<bool> report,
        CancellationToken outerToken)
    {
        idleCts.CancelAfter(TimeSpan.FromSeconds(IdleTimeoutSeconds));
        using var request = CreateRequest(uri, userAgent);
        request.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(pos, end);

        using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, idleCts.Token)
            .ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.OK)
        {
            throw new RangeNotSupportedException();
        }

        if (response.StatusCode != HttpStatusCode.PartialContent)
        {
            throw new HttpRequestException($"分段请求失败：{(int)response.StatusCode} {response.ReasonPhrase}");
        }

        var range = response.Content.Headers.ContentRange;
        if (range is not null && range.From is { } from && from != pos)
        {
            throw new IOException($"服务器返回的分段起点不一致（请求 {pos}，返回 {from}）。");
        }

        await using var source = await response.Content.ReadAsStreamAsync(idleCts.Token).ConfigureAwait(false);
        await using var target = new FileStream(partPath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite,
            BufferSize, FileOptions.Asynchronous | FileOptions.RandomAccess);
        target.Seek(pos, SeekOrigin.Begin);

        var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            while (pos <= end)
            {
                outerToken.ThrowIfCancellationRequested();
                idleCts.CancelAfter(TimeSpan.FromSeconds(IdleTimeoutSeconds));
                var maxRead = (int)Math.Min(buffer.Length, end - pos + 1);
                var read = await source.ReadAsync(buffer.AsMemory(0, maxRead), idleCts.Token).ConfigureAwait(false);
                if (read <= 0)
                {
                    break;
                }

                idleCts.CancelAfter(TimeSpan.FromSeconds(IdleTimeoutSeconds));
                await target.WriteAsync(buffer.AsMemory(0, read), idleCts.Token).ConfigureAwait(false);
                pos += read;
                addDownloaded(read);
                report(false);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        return pos;
    }

    private static async Task DownloadSingleStreamAsync(
        Uri uri,
        string partPath,
        long total,
        string userAgent,
        Action<long, long, string>? onProgress,
        CancellationToken cancellationToken)
    {
        var attempt = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            attempt++;
            var downloaded = 0L;
            var lastReportTicks = 0L;
            var phase = $"正在下载更新包（单连接直下，断线自动重连）";

            void Report(bool force)
            {
                var now = Environment.TickCount64;
                var last = Interlocked.Read(ref lastReportTicks);
                if (!force && now - last < 100)
                {
                    return;
                }
                if (Interlocked.Exchange(ref lastReportTicks, now) == last)
                {
                    onProgress?.Invoke(downloaded, total, phase);
                }
            }

            try
            {
                using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                idleCts.CancelAfter(TimeSpan.FromSeconds(IdleTimeoutSeconds));
                using var request = CreateRequest(uri, userAgent);
                using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, idleCts.Token)
                    .ConfigureAwait(false);
                response.EnsureSuccessStatusCode();

                var contentLength = response.Content.Headers.ContentLength;
                if (contentLength is > 0)
                {
                    total = contentLength.Value;
                }

                await using var source = await response.Content.ReadAsStreamAsync(idleCts.Token).ConfigureAwait(false);
                await using var target = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None,
                    BufferSize, FileOptions.Asynchronous);

                var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
                try
                {
                    while (true)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        idleCts.CancelAfter(TimeSpan.FromSeconds(IdleTimeoutSeconds));
                        var read = await source.ReadAsync(buffer.AsMemory(0, BufferSize), idleCts.Token).ConfigureAwait(false);
                        if (read <= 0)
                        {
                            break;
                        }

                        idleCts.CancelAfter(TimeSpan.FromSeconds(IdleTimeoutSeconds));
                        await target.WriteAsync(buffer.AsMemory(0, read), idleCts.Token).ConfigureAwait(false);
                        downloaded += read;
                        Report(false);
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }

                if (total > 0 && downloaded == total)
                {
                    onProgress?.Invoke(downloaded, total, "下载完成，准备校验更新包…");
                    return;
                }

                throw new IOException($"连接提前结束（已下载 {downloaded} / {total} 字节）。");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }
                onProgress?.Invoke(0, total, $"下载失败（第 {attempt} 次），1 秒后自动重连…");
                await Task.Delay(1000, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static HttpRequestMessage CreateRequest(Uri uri, string userAgent)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.UserAgent.ParseAdd(string.IsNullOrWhiteSpace(userAgent) ? "WindGird-OTA" : userAgent);
        request.Headers.Accept.ParseAdd("*/*");
        return request;
    }
}
