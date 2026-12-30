using System.Collections.Concurrent;
using System.Threading.Channels;
using WindGird.UI.Models;
using WindGird.UI.Services.Driver;
using WindGird.UI.Services.Pe;

namespace WindGird.UI.Services.Realtime;

/// <summary>
/// 无内核驱动的文件系统实时防护。
///
/// 能力边界先说清楚：没有驱动就拿不到"文件写之前"的拦截点，任何用户态方案都只能是
/// **落地即检测**——文件写完了才看到，发现恶意再隔离。这不是实现偷懒，是内核态之外的天花板。
///
/// 在"落地即检测"这个前提下，本实现用的是 Windows 上最接近驱动的做法：
///   1. ReadDirectoryChangesW（FileSystemWatcher）挂在热目录上 —— 内核直接回调，事件驱动，零轮询；
///   2. 64KB 缓冲 + 溢出兜底（缓冲区一满就退化成整目录补扫，不漏文件）；
///   3. 写入合并（debounce）：同一个路径在 1.5 秒内多次事件只处理最后一次，避免边写边扫拿到半截 PE；
///   4. 独占打开探测：等文件句柄真正释放再扫，防止扫到中间态；
///   5. 单例会丢给 ONNX 会话的串行队列，2 个并发 worker，避免磁盘与推理互相拖死；
///   6. 命中阈值 → 立刻加密隔离 + 审计 + 托盘气泡，原文件随机覆写删除。
///
/// 想覆盖整卷（包括 C:\Windows、程序目录、别的用户目录）就要读 USN 变更日志，
/// 那需要管理员权限和卷句柄；本工程默认只挂当前用户的热目录，能在普通权限下跑起来。
/// </summary>
public sealed class RealtimeGuard : IDisposable
{
    private static readonly string[] PeExtensions =
    {
        ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".ax", ".drv", ".pif"
    };

    private static readonly Lazy<RealtimeGuard> Shared = new(() => new RealtimeGuard());

    public static RealtimeGuard Instance => Shared.Value;

    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Channel<string> _queue = Channel.CreateUnbounded<string>(
        new UnboundedChannelOptions { SingleReader = false, SingleWriter = false });

    private readonly ConcurrentDictionary<string, DateTime> _lastQueued =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, byte> _queued =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, byte> _recentHits =
        new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _cts;
    private readonly List<Task> _workers = new();
    private KernelMonitor? _kernelMonitor;

    private long _scanned;
    private long _quarantined;
    private long _skipped;

    public bool IsRunning { get; private set; }

    public IReadOnlyList<string> Roots { get; private set; } = Array.Empty<string>();

    public long ScannedCount => Interlocked.Read(ref _scanned);

    public long QuarantinedCount => Interlocked.Read(ref _quarantined);

    /// <summary>最新一次判定结果（给界面/托盘显示）。</summary>
    public string LastEventText { get; private set; } = "等待文件事件";

    public event Action? StateChanged;

    public event Action<QuarantineEntry>? MaliciousDetected;

    /// <summary>内核 Minifilter 拦截到可疑删除，等待用户确认后调用 ResolveKernelDelete。</summary>
    public event Action<KernelDeleteRequest>? KernelDeleteRequested;

    public void Start()
    {
        if (IsRunning)
        {
            return;
        }

        _cts = new CancellationTokenSource();
        var token = _cts.Token;

        var roots = BuildRoots().Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        Roots = roots;

        foreach (var root in roots)
        {
            try
            {
                var watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 64 * 1024,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName |
                                   NotifyFilters.LastWrite | NotifyFilters.Size
                };

                watcher.Created += (_, e) => Enqueue(e.FullPath);
                watcher.Changed += (_, e) => Enqueue(e.FullPath);
                watcher.Renamed += (_, e) => Enqueue(e.FullPath);
                watcher.Error += (_, e) => OnWatcherError(root, e);

                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch
            {
                // 某个目录无权监听时跳过，不影响其它目录
            }
        }

        // 若系统运行着 WindGird For Development 的内核驱动（WindGirdKernel.sys），
        // 额外接入进程创建 / 镜像加载事件：即使文件落在热目录之外，也能被内核事件第一时间送进扫描队列。
        try
        {
            _kernelMonitor = KernelMonitor.TryStart(OnKernelEvent);
            if (_kernelMonitor is not null)
            {
                var configured = _kernelMonitor.ConfigureFileGuard(BuildKernelGuardConfig());
                AuditLog.Write("realtime", "kernel-monitor", true,
                    configured ? "WindGirdKernel.sys connected, file guard enabled" : "WindGirdKernel.sys connected, file guard unavailable");
            }
        }
        catch
        {
            _kernelMonitor = null;
        }

        for (var i = 0; i < 2; i++)
        {
            _workers.Add(Task.Run(() => WorkerLoopAsync(token), token));
        }

        IsRunning = true;
        AuditLog.Write("realtime", "start", true,
            $"roots={_watchers.Count} kernelMonitor={_kernelMonitor is not null}");
        RaiseState();
    }

    private static KernelFileGuardConfig BuildKernelGuardConfig()
    {
        var roots = new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) is { Length: > 0 } home
                    ? Path.Combine(home, "Downloads")
                    : string.Empty
            }
            .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
            .Select(NtPathMapper.ToNtPathPrefix)
            .Where(p => p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(4)
            .ToArray();

        var cfg = new KernelFileGuardConfig
        {
            Enabled = 1,
            BurstThreshold = 20,
            WindowMs = 1000,
            WaitTimeoutMs = 18000,
            AllowTtlMs = 4000,
            DenyTtlMs = 3000,
            AllowedPid = (uint)Environment.ProcessId,
            RootCount = (uint)roots.Length,
            Root0 = roots.ElementAtOrDefault(0) ?? string.Empty,
            Root1 = roots.ElementAtOrDefault(1) ?? string.Empty,
            Root2 = roots.ElementAtOrDefault(2) ?? string.Empty,
            Root3 = roots.ElementAtOrDefault(3) ?? string.Empty,
        };
        return cfg;
    }

    /// <summary>回复内核删除确认请求。</summary>
    public bool ResolveKernelDelete(uint requestId, bool allow) =>
        _kernelMonitor?.ResolveDeleteRequest(requestId, allow) ?? false;

    /// <summary>内核驱动回调：进程/镜像事件送扫描队列；删除确认事件交给界面。</summary>
    private void OnKernelEvent(KernelEvent evt)
    {
        if (evt.Type == KernelEvent.DeleteQuery)
        {
            try
            {
                var handler = KernelDeleteRequested;
                if (handler is not null)
                {
                    handler(new KernelDeleteRequest(evt.Reserved, evt.ProcessId, (int)evt.ParentProcessId, evt.ImagePath));
                }
                else
                {
                    // 没有界面处理时立刻拒绝，避免内核等待到超时。
                    _kernelMonitor?.ResolveDeleteRequest(evt.Reserved, false);
                }
            }
            catch
            {
                _kernelMonitor?.ResolveDeleteRequest(evt.Reserved, false);
            }
            return;
        }

        if (string.IsNullOrEmpty(evt.ImagePath))
        {
            return;
        }

        if (evt.Type != KernelEvent.ProcessCreate && evt.Type != KernelEvent.ImageLoad)
        {
            return;
        }

        try
        {
            var path = NtPathMapper.ToWin32Path(evt.ImagePath);
            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
                Enqueue(path);
            }
        }
        catch
        {
            // 忽略单个事件
        }
    }

    public void Stop()
    {
        if (!IsRunning)
        {
            return;
        }

        try
        {
            if (_kernelMonitor is not null)
            {
                _kernelMonitor.ConfigureFileGuard(new KernelFileGuardConfig
                {
                    Enabled = 0,
                    Root0 = string.Empty,
                    Root1 = string.Empty,
                    Root2 = string.Empty,
                    Root3 = string.Empty,
                });
                _kernelMonitor.Dispose();
            }
        }
        catch
        {
            // 忽略
        }

        _kernelMonitor = null;

        foreach (var watcher in _watchers)
        {
            try
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
            }
            catch
            {
                // 忽略
            }
        }

        _watchers.Clear();

        try
        {
            _cts?.Cancel();
        }
        catch
        {
            // 忽略
        }

        _cts?.Dispose();
        _cts = null;
        _workers.Clear();
        _queued.Clear();
        _lastQueued.Clear();

        IsRunning = false;
        LastEventText = "实时防护已停止";
        AuditLog.Write("realtime", "stop", true, "user");
        RaiseState();
    }

    public void Dispose() => Stop();

    private static IEnumerable<string> BuildRoots()
    {
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        yield return Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        yield return Path.Combine(user, "Downloads");
        yield return Path.GetTempPath();
        yield return Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        yield return Path.Combine(user, "Desktop");
    }

    private void OnWatcherError(string root, ErrorEventArgs e)
    {
        // 缓冲区溢出：内核丢了事件，退化成"补扫这个目录下最近 10 分钟改过的 PE"
        LastEventText = $"{Path.GetFileName(root)} 变更队列溢出，已触发补扫";
        RaiseState();

        _ = Task.Run(() =>
        {
            try
            {
                var since = DateTime.UtcNow.AddMinutes(-10);
                foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
                {
                    if (!PeExtensions.Contains(Path.GetExtension(file), StringComparer.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    try
                    {
                        if (File.GetLastWriteTimeUtc(file) >= since)
                        {
                            Enqueue(file);
                        }
                    }
                    catch
                    {
                        // 单个文件失败继续
                    }
                }
            }
            catch
            {
                // 补扫失败不影响主流程
            }
        });
    }

    private void Enqueue(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return;
        }

        var ext = Path.GetExtension(path);
        if (!PeExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase))
        {
            return;
        }

        if (IsExcluded(path))
        {
            Interlocked.Increment(ref _skipped);
            return;
        }

        // 写入合并：同一路径 1.5 秒内只处理最后一次
        var now = DateTime.UtcNow;
        _lastQueued[path] = now;

        if (!_queued.TryAdd(path, 0))
        {
            return;
        }

        _ = Task.Delay(1500).ContinueWith(t =>
        {
            if (_lastQueued.TryGetValue(path, out var latest) && (DateTime.UtcNow - latest).TotalMilliseconds < 1400)
            {
                // 期间又来过事件，交给下一轮
                _queued.TryRemove(path, out _);
                return;
            }

            if (_queue.Writer.TryWrite(path))
            {
                _queued.TryRemove(path, out _);
            }
        }, TaskScheduler.Default);
    }

    private static bool IsExcluded(string path)
    {
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(windir) &&
            path.StartsWith(windir, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (path.StartsWith(AppSettings.DataDirectory, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 隔离区自身是加密容器，扫它没有意义
        return path.Contains(@"\WindGird\quarantine\", StringComparison.OrdinalIgnoreCase);
    }

    private async Task WorkerLoopAsync(CancellationToken token)
    {
        try
        {
            await foreach (var path in _queue.Reader.ReadAllAsync(token).ConfigureAwait(false))
            {
                try
                {
                    await HandleCandidateAsync(path, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch
                {
                    // 单文件失败不打断循环
                }
            }
        }
        catch (OperationCanceledException)
        {
            // 正常停止
        }
    }

    private async Task HandleCandidateAsync(string path, CancellationToken token)
    {
        try { Services.Recording.ProtectionRecorder.Report("修改/落地文件", path); } catch { }
        if (!File.Exists(path))
        {
            return;
        }

        // 等文件句柄真正释放（最多 4 秒）
        for (var i = 0; i < 16; i++)
        {
            if (token.IsCancellationRequested)
            {
                return;
            }

            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
                break;
            }
            catch (IOException)
            {
                await Task.Delay(250, token).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }
        }

        long size;
        try
        {
            size = new FileInfo(path).Length;
        }
        catch
        {
            return;
        }

        if (size <= 0 || size > 512L * 1024 * 1024)
        {
            return;
        }

        if (_recentHits.ContainsKey(path))
        {
            return;
        }

        string sha;
        try
        {
            sha = TrustStore.ComputeSha256File(path);
        }
        catch
        {
            return;
        }

        if (TrustStore.IsTrusted(sha, path))
        {
            Interlocked.Increment(ref _skipped);
            return;
        }

        var threshold = AppSettings.Current.MaliciousThreshold;

        ScanOutcome outcome;
        try
        {
            outcome = await LocalScanner.Instance.ScanFileAsync(path, threshold, token).ConfigureAwait(false);
        }
        catch (NotPeFileException)
        {
            return;
        }
        catch
        {
            return;
        }

        Interlocked.Increment(ref _scanned);
        var name = Path.GetFileName(path);

        // 受信任发布者的签名产物：直接放行，单独记一条审计（区别于"模型判安全"）
        if (outcome.Verdict == "trusted")
        {
            Interlocked.Increment(ref _skipped);
            LastEventText = $"放行 {name}（受信任的发布者签名）";
            AuditLog.Write("realtime", "trusted-publisher", true, $"{path} {outcome.Note}");
            RaiseState();
            return;
        }

        if (outcome.Verdict != "malicious")
        {
            LastEventText = $"放行 {name}（得分 {outcome.Score:0.0000}）";

            // 临时目录噪声太大不记账，桌面/下载/启动项这类"用户真正放文件的地方"留审计。
            if (!path.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase))
            {
                AuditLog.Write("realtime", "allow", true, $"{path} score={outcome.Score:0.0000}");
            }

            RaiseState();
            return;
        }

        LastEventText = $"拦下 {name}（得分 {outcome.Score:0.0000}），已隔离";
        try { Services.Recording.ProtectionRecorder.MarkRisky("修改/落地文件", $"{path}（{outcome.Score:0.0000}）"); } catch { }
        _recentHits.TryAdd(path, 0);

        QuarantineEntry? entry = null;
        try
        {
            entry = QuarantineStore.Quarantine(path, outcome.Score, "实时防护自动隔离");
        }
        catch
        {
            // 隔离失败（被占用等）只记录，不伪造成功
        }

        if (entry is null)
        {
            AuditLog.Write("realtime", "quarantine-failed", false, path);
            RaiseState();
            return;
        }

        Interlocked.Increment(ref _quarantined);
        AuditLog.Write("realtime", "quarantine", true, $"{path} score={outcome.Score:0.0000}");
        RaiseState();

        try
        {
            MaliciousDetected?.Invoke(entry);
        }
        catch
        {
            // 通知失败忽略
        }
    }

    private void RaiseState()
    {
        try
        {
            StateChanged?.Invoke();
        }
        catch
        {
            // 忽略
        }
    }
}

