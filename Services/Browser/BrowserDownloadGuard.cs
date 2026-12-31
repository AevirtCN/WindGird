using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using WindGird.UI.Models;
using WindGird.UI.Services.Pe;
using WindGird.UI.Services.Wpf;

namespace WindGird.UI.Services.Browser;

/// <summary>
/// V1.1 浏览器下载提前检测与阻断：
///   1. 从 Edge / Chrome / Firefox 本机数据库嗅探新出现的下载链接；
///   2. 用 64 线程把链接预取到沙箱目录（不直接落到用户下载目录）；
///   3. 沙箱内提前跑模型与深度检测；
///   4. 判定恶意 → 立即取消/清理浏览器下载、加入阻断列表、隔离预取样本、右下角 WPF 弹窗。
/// </summary>
public sealed class BrowserDownloadGuard
{
    private static readonly Lazy<BrowserDownloadGuard> Shared = new(() => new BrowserDownloadGuard());
    public static BrowserDownloadGuard Instance => Shared.Value;

    private readonly BrowserUrlWatcher _watcher = new();
    private readonly ConcurrentDictionary<string, byte> _inFlight = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _partialSeen = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _blocked = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _cts;
    private Task? _loop;

    private static string BlockFile => Path.Combine(AppSettings.DataDirectory, "browser-blocklist.txt");
    private static string SandboxRoot => Path.Combine(AppSettings.DataDirectory, "Sandbox", "browser");
    private static string DownloadsDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");

    public bool IsRunning { get; private set; }
    private long _blockedCount;
    public long BlockedCount => Interlocked.Read(ref _blockedCount);
    public string LastStatus { get; private set; } = "等待浏览器下载事件";

    private BrowserDownloadGuard()
    {
        LoadBlocklist();
    }

    public void Start()
    {
        if (IsRunning || !AppSettings.Current.BrowserDownloadGuardEnabled) return;
        _cts = new CancellationTokenSource();
        IsRunning = true;
        _loop = Task.Run(() => LoopAsync(_cts.Token));
        AuditLog.Write("browser", "guard-start", true, "threads=64");
    }

    public void Stop()
    {
        if (!IsRunning) return;
        try { _cts?.Cancel(); } catch { }
        _cts?.Dispose();
        _cts = null;
        IsRunning = false;
        AuditLog.Write("browser", "guard-stop", true, "user");
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                // 1) 新链接
                foreach (var url in _watcher.Poll())
                {
                    if (IsBlocked(url))
                    {
                        await CancelUrlDownloadsAsync(url, Path.GetFileName(new Uri(url).LocalPath), "链接命中阻断列表").ConfigureAwait(false);
                        continue;
                    }
                    if (_inFlight.TryAdd(url, 0))
                    {
                        _ = Task.Run(async () =>
                        {
                            try { await PrefetchAndScanAsync(url, ct).ConfigureAwait(false); }
                            finally { _inFlight.TryRemove(url, out _); }
                        }, ct);
                    }
                }

                // 2) 浏览器下载中的临时文件（.crdownload / .part / .tmp ...）
                ScanPartialDownloads();

                // 3) 新落地到下载目录的可疑文件（URL 没嗅探到时兜底）
                if (Directory.Exists(DownloadsDir))
                {
                    foreach (var file in Directory.EnumerateFiles(DownloadsDir))
                    {
                        var ext = Path.GetExtension(file);
                        if (!IsRiskyExtension(ext)) continue;
                        if (_partialSeen.ContainsKey(file)) continue;
                        try
                        {
                            var info = new FileInfo(file);
                            if (info.Length <= 0 || DateTime.UtcNow - info.LastWriteTimeUtc > TimeSpan.FromMinutes(2)) continue;
                            if (info.Length == 0) continue;
                        }
                        catch { continue; }
                        _partialSeen[file] = DateTime.UtcNow;
                        _ = ScanLocalDownloadedFileAsync(file, ct);
                    }
                }
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                AuditLog.Write("browser", "loop", false, ex.Message);
            }

            try { await Task.Delay(1200, ct).ConfigureAwait(false); } catch { return; }
        }
    }

    private void ScanPartialDownloads()
    {
        try
        {
            if (!Directory.Exists(DownloadsDir)) return;
            var recentUrls = _watcher.RecentUrls;
            foreach (var file in Directory.EnumerateFiles(DownloadsDir))
            {
                var ext = Path.GetExtension(file).ToLowerInvariant();
                if (ext is not (".crdownload" or ".part" or ".partial" or ".tmp" or ".opdownload" or ".download")) continue;
                if (_partialSeen.TryGetValue(file, out var seen) && DateTime.UtcNow - seen < TimeSpan.FromSeconds(20)) continue;
                _partialSeen[file] = DateTime.UtcNow;

                var baseName = Path.GetFileNameWithoutExtension(file);
                var match = recentUrls.FirstOrDefault(u => Path.GetFileName(new Uri(u).LocalPath).StartsWith(baseName, StringComparison.OrdinalIgnoreCase));
                if (match is null) continue;
                if (IsBlocked(match))
                {
                    _ = CancelUrlDownloadsAsync(match, baseName, "链接命中阻断列表");
                    continue;
                }
                if (_inFlight.TryAdd(match, 0))
                {
                    var partial = file;
                    _ = Task.Run(async () =>
                    {
                        try { await PrefetchAndScanAsync(match, _cts?.Token ?? CancellationToken.None, partial).ConfigureAwait(false); }
                        finally { _inFlight.TryRemove(match, out _); }
                    });
                }
            }
        }
        catch { }
    }

    private async Task PrefetchAndScanAsync(string url, CancellationToken ct, string? partialPath = null)
    {
        var result = await ScanUrlForExtensionAsync(url, null, ct).ConfigureAwait(false);
        if (result.Verdict == "malicious")
        {
            await CancelUrlDownloadsAsync(url, Path.GetFileName(new Uri(url).LocalPath),
                result.FromBlocklist ? "链接命中阻断列表" : "预检恶意").ConfigureAwait(false);
            if (result.FromBlocklist) return;
        }
        LastStatus = result.Verdict switch
        {
            "malicious" => $"已阻断：{result.FileName}",
            "suspicious" => $"预检可疑：{result.FileName}",
            "clean" => $"预检通过：{result.FileName}",
            _ => $"预检失败：{result.FileName}"
        };
        _ = partialPath;
    }

    public sealed class BrowserScanResult
    {
        public string Verdict { get; init; } = "clean";
        public double Score { get; init; }
        public string Reason { get; init; } = "";
        public string FileName { get; init; } = "";
        public bool FromBlocklist { get; init; }
    }

    /// <summary>
    /// Edge 扩展通过本机回环接口调用：预取到沙箱、深度扫描并返回结论。
    /// 恶意链接会被写入阻断列表、隔离样本并弹出通知；扩展收到 malicious 后取消浏览器下载。
    /// </summary>
    public async Task<BrowserScanResult> ScanUrlForExtensionAsync(string url, string? fileNameHint, CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return new BrowserScanResult { Verdict = "clean", Reason = "unsupported-url" };
        }
        if (IsBlocked(url))
        {
            return new BrowserScanResult { Verdict = "malicious", Score = 1.0, Reason = "blocklist", FileName = SafeFileName(url, fileNameHint), FromBlocklist = true };
        }
        // V1.5.0 OneSync 预下载防护：先跑本机网页规则，高置信度恶意链接不下载直接阻断。
        var pageVerdict = WebUrlGuard.Analyze(url);
        if (pageVerdict.IsMalicious)
        {
            Block(url);
            if (!string.IsNullOrEmpty(pageVerdict.Host)) WebUrlGuard.BlockHost(pageVerdict.Host);
            Interlocked.Increment(ref _blockedCount);
            try { Services.Recording.ProtectionRecorder.MarkRisky("拦截下载", $"{SafeFileName(url, fileNameHint)} · {pageVerdict.Reason}"); } catch { }
            ToastCenter.Malicious("已阻断危险下载链接",
                $"{SafeFileName(url, fileNameHint)} 命中 OneSync 网页防护规则：{pageVerdict.Reason}。",
                "打开隔离区", () => App.MainWindow?.NavigateTo("quarantine"));
            return new BrowserScanResult { Verdict = "malicious", Score = pageVerdict.Score / 100.0, Reason = "url-rule:" + pageVerdict.Reason, FileName = SafeFileName(url, fileNameHint) };
        }
        if (!AppSettings.Current.BrowserDownloadGuardEnabled)
        {
            return new BrowserScanResult { Verdict = "clean", Reason = "guard-disabled", FileName = SafeFileName(url, fileNameHint) };
        }

        var fileName = SafeFileName(url, fileNameHint);
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(url))).ToLowerInvariant()[..16];
        var workDir = Path.Combine(SandboxRoot, key);
        var prefetchPath = Path.Combine(workDir, fileName);

        try
        {
            Directory.CreateDirectory(workDir);
            try { Services.Recording.ProtectionRecorder.Report("访问网址", url); } catch { }
            LastStatus = $"64 线程预取：{fileName}";
            var length = await ParallelDownloader.DownloadAsync(url, prefetchPath, 64, null, ct).ConfigureAwait(false);
            if (length <= 0)
            {
                return new BrowserScanResult { Verdict = "error", Reason = "empty-or-download-failed", FileName = fileName };
            }

            LastStatus = $"沙箱预检：{fileName}";
            var threshold = AppSettings.Current.MaliciousThreshold;
            var outcome = await LocalScanner.Instance.ScanFileAsync(prefetchPath, threshold, ct).ConfigureAwait(false);
            AuditLog.Write("browser", "prefetch-scan", true, $"{fileName} len={length} verdict={outcome.Verdict} score={outcome.Score:0.0000}");

            if (outcome.Verdict == "malicious")
            {
                Block(url);
                try { QuarantineStore.Quarantine(prefetchPath, outcome.Score, "Edge 扩展下载拦截"); } catch { }
                Interlocked.Increment(ref _blockedCount);
                try { Services.Recording.ProtectionRecorder.MarkRisky("拦截下载", $"{fileName}（{outcome.Score:0.0000}）来自 {url}"); } catch { }
                ToastCenter.Malicious(
                    "已阻断并取消浏览器下载",
                    $"{fileName} 在沙箱预检中判定为恶意（{outcome.Score:0.0000}），已取消浏览器下载并移入隔离区。",
                    "打开隔离区",
                    () => App.MainWindow?.NavigateTo("quarantine"));
                return new BrowserScanResult { Verdict = "malicious", Score = outcome.Score, Reason = "scanner-malicious", FileName = fileName };
            }
            if (outcome.Verdict == "suspicious")
            {
                ToastCenter.Warning("浏览器下载预检：可疑", $"{fileName} 未命中模型但被深度规则标为可疑，请谨慎运行。");
                return new BrowserScanResult { Verdict = "suspicious", Score = outcome.Score, Reason = "scanner-suspicious", FileName = fileName };
            }
            return new BrowserScanResult { Verdict = "clean", Score = outcome.Score, Reason = "ok", FileName = fileName };
        }
        catch (Exception ex)
        {
            AuditLog.Write("browser", "prefetch-failed", false, $"{url} {ex.Message}");
            return new BrowserScanResult { Verdict = "error", Reason = ex.Message, FileName = fileName };
        }
        finally
        {
            // 不让预取副本长期占空间；恶意样本已被 QuarantineStore 加密搬走
            try
            {
                if (Directory.Exists(workDir)) Directory.Delete(workDir, true);
            }
            catch { }
        }
    }

    private static string SafeFileName(string url, string? hint)
    {
        string fileName;
        if (!string.IsNullOrWhiteSpace(hint))
        {
            fileName = Path.GetFileName(hint);
        }
        else
        {
            try { fileName = Path.GetFileName(Uri.UnescapeDataString(new Uri(url).LocalPath)); }
            catch { fileName = ""; }
        }
        if (string.IsNullOrWhiteSpace(fileName)) fileName = "download.bin";
        foreach (var bad in Path.GetInvalidFileNameChars()) fileName = fileName.Replace(bad, '_');
        if (fileName.Length > 180) fileName = fileName[..180];
        return fileName;
    }

    private async Task ScanLocalDownloadedFileAsync(string file, CancellationToken ct)
    {
        try
        {
            // 文件刚落地时浏览器可能还没完全释放句柄，短重试后再扫，避免误报“扫描失败”。
            ScanOutcome? outcome = null;
            for (var attempt = 0; attempt < 4 && outcome is null; attempt++)
            {
                try
                {
                    outcome = await LocalScanner.Instance.ScanFileAsync(file, AppSettings.Current.MaliciousThreshold, ct).ConfigureAwait(false);
                }
                catch (IOException) when (attempt < 3)
                {
                    await Task.Delay(300, ct).ConfigureAwait(false);
                }
            }
            if (outcome is null) return;

            var name = Path.GetFileName(file);
            AuditLog.Write("browser", "local-download-scan", true, $"{name} verdict={outcome.Verdict} score={outcome.Score:0.0000}");

            if (outcome.Verdict == "malicious")
            {
                QuarantineEntry? entry = null;
                try { entry = QuarantineStore.Quarantine(file, outcome.Score, "下载目录自动拦截"); } catch { }
                try { Services.Recording.ProtectionRecorder.MarkRisky("拦截下载", $"{name}（{outcome.Score:0.0000}）"); } catch { }
                ToastCenter.Malicious("已拦截恶意下载", $"{name} 判定为恶意（{outcome.Score:0.0000}），已移入隔离区。",
                    "打开隔离区", () => App.MainWindow?.NavigateTo("quarantine"));
                return;
            }

            if (outcome.Verdict == "suspicious")
            {
                // 下载完成即“打开前拦截”：先给可疑文件亮红灯，把选择权交给用户。
                try { Services.Recording.ProtectionRecorder.MarkRisky("可疑下载", $"{name}（{outcome.Score:0.0000}）"); } catch { }
                Services.Wpf.WpfBridge.Toast(
                    "下载完成 · 打开前请先复核",
                    $"{name} 未命中模型强恶意阈值，但被深度规则标为可疑（{outcome.Score:0.0000}）。建议先送入 OneSync 沙箱看它到底做了什么。",
                    "warning",
                    "送入沙箱",
                    () => App.MainWindow?.OpenInSandbox(file),
                    "仍然打开",
                    () => OpenDownloadedFile(file),
                    12);
                return;
            }

            if (outcome.Verdict == "trusted")
            {
                return;
            }

            Services.Wpf.WpfBridge.Toast(
                "下载已完成 · 自动预检通过",
                $"{name} 未命中本地模型恶意阈值（{outcome.Score:0.0000}）。运行前仍可在 OneSync 沙箱里再看一遍行为。",
                "clean",
                "送入沙箱",
                () => App.MainWindow?.OpenInSandbox(file),
                autoDismissSeconds: 6);
        }
        catch (OperationCanceledException)
        {
            // 正常退出
        }
        catch (Exception ex)
        {
            AuditLog.Write("browser", "local-download-scan-failed", false, $"{Path.GetFileName(file)} {ex.Message}");
        }
    }

    private static void OpenDownloadedFile(string file)
    {
        try
        {
            if (!File.Exists(file)) return;
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(file) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            AuditLog.Write("browser", "open-download-failed", false, ex.Message);
        }
    }

    private async Task CancelUrlDownloadsAsync(string url, string fileName, string reason)
    {
        var baseName = Path.GetFileNameWithoutExtension(fileName);
        var roots = new[] { DownloadsDir, Path.GetTempPath() };
        for (var attempt = 0; attempt < 8; attempt++)
        {
            foreach (var root in roots)
            {
                try
                {
                    if (!Directory.Exists(root)) continue;
                    foreach (var f in Directory.EnumerateFiles(root, "*", SearchOption.TopDirectoryOnly))
                    {
                        var name = Path.GetFileName(f);
                        if (!name.StartsWith(baseName, StringComparison.OrdinalIgnoreCase)) continue;
                        var ext = Path.GetExtension(f).ToLowerInvariant();
                        if (ext is ".crdownload" or ".part" or ".partial" or ".tmp" or ".opdownload" or ".download" || name.Equals(fileName, StringComparison.OrdinalIgnoreCase))
                        {
                            try
                            {
                                File.SetAttributes(f, FileAttributes.Normal);
                                File.Delete(f);
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
            await Task.Delay(350).ConfigureAwait(false);
        }
        AuditLog.Write("browser", "download-cancelled", true, $"{fileName} {reason} url={url}");
    }

    private static bool IsRiskyExtension(string ext)
    {
        ext = ext.ToLowerInvariant();
        return ext is ".exe" or ".msi" or ".scr" or ".bat" or ".cmd" or ".ps1" or ".vbs" or ".js" or ".hta" or ".lnk" or ".com" or ".pif" or ".jar";
    }

    public bool IsBlocked(string url) => _blocked.ContainsKey(UrlKey(url));

    public void Block(string url)
    {
        var key = UrlKey(url);
        if (!_blocked.TryAdd(key, 0)) return;
        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            File.AppendAllText(BlockFile, key + Environment.NewLine);
        }
        catch { }
    }

    private void LoadBlocklist()
    {
        try
        {
            if (!File.Exists(BlockFile)) return;
            foreach (var line in File.ReadAllLines(BlockFile))
            {
                if (!string.IsNullOrWhiteSpace(line)) _blocked.TryAdd(line.Trim(), 0);
            }
        }
        catch { }
    }

    private static string UrlKey(string url) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(url.Trim()))).ToLowerInvariant();
}