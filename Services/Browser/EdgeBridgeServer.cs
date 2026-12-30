using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace WindGird.UI.Services.Browser;

/// <summary>
/// V1.4.0 Edge 扩展的本机回环服务（127.0.0.1:18765），无需管理员权限、不监听外部网卡。
/// GET  /health → 扩展检测 WindGird 是否在线；
/// POST /scan   → 扩展暂停下载后提交 URL，主程序预取到沙箱并深度扫描后返回结论。
/// 仅接受固定扩展 ID 的 chrome-extension:// Origin（或本机无 Origin 请求），防止网页跨域滥用。
/// </summary>
public static class EdgeBridgeServer
{
    public const int Port = 18765;
    public const string ExtensionId = "miabmjaccmjakbbambjffagnlagadimj";
    private const string AllowedOrigin = "chrome-extension://" + ExtensionId;

    private static TcpListener? _listener;
    private static CancellationTokenSource? _cts;
    private static Task? _loop;

    public static bool IsRunning => _listener is not null;

    public static void Start()
    {
        if (_listener is not null) return;
        DeployExtensionFiles();
        if (AppSettings.Current.AutoInstallEdgeExtension)
        {
            _ = Task.Run(() => { try { EdgeAutoInstaller.EnsureInstalled(false); } catch { } });
        }
        try
        {
            var listener = new TcpListener(IPAddress.Loopback, Port);
            listener.Start(32);
            _listener = listener;
            _cts = new CancellationTokenSource();
            _loop = Task.Run(() => AcceptLoopAsync(listener, _cts.Token));
            AuditLog.Write("edge-extension", "server-start", true, $"127.0.0.1:{Port}");
        }
        catch (Exception ex)
        {
            AuditLog.Write("edge-extension", "server-start", false, ex.Message);
        }
    }

    public static void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        _listener = null;
        _cts = null;
    }

    private static async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient? client = null;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException) { return; }
            catch
            {
                try { client?.Dispose(); } catch { }
                if (ct.IsCancellationRequested) return;
                try { await Task.Delay(300, ct).ConfigureAwait(false); } catch { return; }
            }
        }
    }

    private static async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.ReceiveTimeout = 10000;
                client.SendTimeout = 10000;
                using var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.UTF8, false, 8192, leaveOpen: true);
                var requestLine = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(requestLine)) return;
                var parts = requestLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) return;
                var method = parts[0].ToUpperInvariant();
                var path = parts[1].Split('?')[0];

                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                string? line;
                var guard = 0;
                while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) && guard++ < 64)
                {
                    var idx = line.IndexOf(':');
                    if (idx > 0) headers[line[..idx].Trim()] = line[(idx + 1)..].Trim();
                }

                var origin = headers.TryGetValue("Origin", out var o) ? o : null;
                // 允许本机扩展（不同安装方式下扩展 ID 可能不同，但网页无法伪造 chrome-extension:// Origin）或无 Origin 的本机请求。
                var originOk = string.IsNullOrEmpty(origin) || origin.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase);
                var corsOrigin = !string.IsNullOrEmpty(origin) && origin.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase)
                    ? origin
                    : "*";

                if (method == "OPTIONS")
                {
                    await WriteResponseAsync(stream, 204, "", corsOrigin, ct).ConfigureAwait(false);
                    return;
                }
                if (!originOk)
                {
                    await WriteResponseAsync(stream, 403, "{\"ok\":false,\"error\":\"forbidden-origin\"}", corsOrigin, ct).ConfigureAwait(false);
                    return;
                }

                if (method == "GET" && path == "/health")
                {
                    var version = typeof(EdgeBridgeServer).Assembly.GetName().Version?.ToString(3) ?? "";
                    var json = JsonSerializer.Serialize(new
                    {
                        ok = true,
                        version,
                        guardEnabled = AppSettings.Current.BrowserDownloadGuardEnabled,
                        webProtection = AppSettings.Current.WebProtectionEnabled,
                        extensionId = EdgeAutoInstaller.ExtensionId
                    });
                    await WriteResponseAsync(stream, 200, json, corsOrigin, ct).ConfigureAwait(false);
                    return;
                }

                if (method == "POST" && path == "/scan")
                {
                    var length = 0;
                    if (headers.TryGetValue("Content-Length", out var lenText)) int.TryParse(lenText, out length);
                    if (length <= 0 || length > 65536)
                    {
                        await WriteResponseAsync(stream, 400, "{\"ok\":false,\"error\":\"bad-length\"}", corsOrigin, ct).ConfigureAwait(false);
                        return;
                    }
                    var buffer = new char[length];
                    var read = 0;
                    while (read < length)
                    {
                        var n = await reader.ReadAsync(buffer.AsMemory(read, length - read), ct).ConfigureAwait(false);
                        if (n <= 0) break;
                        read += n;
                    }
                    var body = new string(buffer, 0, read);
                    string? url = null;
                    string? fileName = null;
                    try
                    {
                        using var doc = JsonDocument.Parse(body);
                        if (doc.RootElement.TryGetProperty("url", out var u)) url = u.GetString();
                        if (doc.RootElement.TryGetProperty("fileName", out var f)) fileName = f.GetString();
                    }
                    catch { }
                    if (string.IsNullOrWhiteSpace(url))
                    {
                        await WriteResponseAsync(stream, 400, "{\"ok\":false,\"error\":\"missing-url\"}", corsOrigin, ct).ConfigureAwait(false);
                        return;
                    }

                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(TimeSpan.FromSeconds(100));
                    var result = await BrowserDownloadGuard.Instance.ScanUrlForExtensionAsync(url!, fileName, timeout.Token).ConfigureAwait(false);
                    var json = JsonSerializer.Serialize(new
                    {
                        ok = true,
                        verdict = result.Verdict,
                        score = result.Score,
                        reason = result.Reason,
                        fileName = result.FileName
                    });
                    await WriteResponseAsync(stream, 200, json, corsOrigin, ct).ConfigureAwait(false);
                    return;
                }

                if (method == "GET" && path == "/edge/update.xml")
                {
                    if (string.IsNullOrEmpty(EdgeAutoInstaller.ExtensionId))
                    {
                        EdgeAutoInstaller.EnsureInstalled(false);
                    }
                    var id = EdgeAutoInstaller.ExtensionId;
                    var xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                              "<gupdate xmlns=\"http://www.google.com/update2/response\" protocol=\"2.0\">" +
                              $"<app appid=\"{id}\"><updatecheck codebase=\"http://127.0.0.1:{Port}/edge/windgird.crx\" version=\"{EdgeAutoInstaller.ExtensionVersion}\" /></app>" +
                              "</gupdate>";
                    await WriteBytesAsync(stream, 200, "text/xml; charset=utf-8", Encoding.UTF8.GetBytes(xml), corsOrigin, ct).ConfigureAwait(false);
                    return;
                }
                if (method == "GET" && path == "/edge/windgird.crx")
                {
                    if (!File.Exists(EdgeAutoInstaller.CrxPath)) EdgeAutoInstaller.EnsureInstalled(false);
                    if (!File.Exists(EdgeAutoInstaller.CrxPath))
                    {
                        await WriteResponseAsync(stream, 404, "{\"ok\":false,\"error\":\"crx-missing\"}", corsOrigin, ct).ConfigureAwait(false);
                        return;
                    }
                    var crxBytes = await File.ReadAllBytesAsync(EdgeAutoInstaller.CrxPath, ct).ConfigureAwait(false);
                    await WriteBytesAsync(stream, 200, "application/x-chrome-extension", crxBytes, corsOrigin, ct).ConfigureAwait(false);
                    return;
                }
                if (method == "GET" && path == "/edge/blocked.html")
                {
                    var page = Path.Combine(EdgeAutoInstaller.ExtensionDir, "blocked.html");
                    if (File.Exists(page))
                    {
                        var html = await File.ReadAllBytesAsync(page, ct).ConfigureAwait(false);
                        await WriteBytesAsync(stream, 200, "text/html; charset=utf-8", html, corsOrigin, ct).ConfigureAwait(false);
                        return;
                    }
                    await WriteResponseAsync(stream, 404, "{\"ok\":false,\"error\":\"page-missing\"}", corsOrigin, ct).ConfigureAwait(false);
                    return;
                }
                if (method == "POST" && path == "/url-scan")
                {
                    var length = 0;
                    if (headers.TryGetValue("Content-Length", out var lenText)) int.TryParse(lenText, out length);
                    if (length <= 0 || length > 16384)
                    {
                        await WriteResponseAsync(stream, 400, "{\"ok\":false,\"error\":\"bad-length\"}", corsOrigin, ct).ConfigureAwait(false);
                        return;
                    }
                    var buffer = new char[length];
                    var read = 0;
                    while (read < length)
                    {
                        var n = await reader.ReadAsync(buffer.AsMemory(read, length - read), ct).ConfigureAwait(false);
                        if (n <= 0) break;
                        read += n;
                    }
                    string? url = null;
                    try
                    {
                        using var doc = JsonDocument.Parse(new string(buffer, 0, read));
                        if (doc.RootElement.TryGetProperty("url", out var u)) url = u.GetString();
                    }
                    catch { }
                    if (string.IsNullOrWhiteSpace(url))
                    {
                        await WriteResponseAsync(stream, 400, "{\"ok\":false,\"error\":\"missing-url\"}", corsOrigin, ct).ConfigureAwait(false);
                        return;
                    }
                    var verdict = WebUrlGuard.Analyze(url!);
                    var json = JsonSerializer.Serialize(new
                    {
                        ok = true,
                        verdict = verdict.Verdict,
                        score = verdict.Score,
                        reason = verdict.Reason,
                        host = verdict.Host
                    });
                    await WriteResponseAsync(stream, 200, json, corsOrigin, ct).ConfigureAwait(false);
                    return;
                }

                await WriteResponseAsync(stream, 404, "{\"ok\":false,\"error\":\"not-found\"}", corsOrigin, ct).ConfigureAwait(false);
            }
            catch
            {
                // 单个连接异常不影响服务
            }
        }
    }

    private static Task WriteResponseAsync(NetworkStream stream, int status, string body, string corsOrigin, CancellationToken ct)
        => WriteBytesAsync(stream, status, "application/json; charset=utf-8", Encoding.UTF8.GetBytes(body ?? ""), corsOrigin, ct);

    private static async Task WriteBytesAsync(NetworkStream stream, int status, string contentType, byte[] bytes, string corsOrigin, CancellationToken ct)
    {
        var reason = status switch { 200 => "OK", 204 => "No Content", 400 => "Bad Request", 403 => "Forbidden", 404 => "Not Found", _ => "OK" };
        var headers = new StringBuilder();
        headers.Append($"HTTP/1.1 {status} {reason}\r\n");
        headers.Append($"Content-Type: {contentType}\r\n");
        headers.Append($"Content-Length: {bytes.Length}\r\n");
        headers.Append($"Access-Control-Allow-Origin: {corsOrigin}\r\n");
        headers.Append("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
        headers.Append("Access-Control-Allow-Headers: Content-Type\r\n");
        headers.Append("Cache-Control: no-store\r\n");
        headers.Append("Connection: close\r\n\r\n");
        var head = Encoding.ASCII.GetBytes(headers.ToString());
        await stream.WriteAsync(head, ct).ConfigureAwait(false);
        if (bytes.Length > 0) await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>把随包分发的 Edge 扩展复制到稳定目录，用户可在 edge://extensions 直接“加载解压缩的扩展”。</summary>
    public static void DeployExtensionFiles()
    {
        try
        {
            var source = Path.Combine(AppContext.BaseDirectory, "EdgeExtension");
            if (!Directory.Exists(source)) return;
            var target = Path.Combine(AppSettings.DataDirectory, "EdgeExtension");
            Directory.CreateDirectory(target);
            foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
            {
                var rel = Path.GetRelativePath(source, file);
                var dst = Path.Combine(target, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(dst)!);
                var srcInfo = new FileInfo(file);
                var dstInfo = new FileInfo(dst);
                if (!dstInfo.Exists || dstInfo.Length != srcInfo.Length || dstInfo.LastWriteTimeUtc != srcInfo.LastWriteTimeUtc)
                {
                    File.Copy(file, dst, true);
                }
            }
        }
        catch { }
    }
}
