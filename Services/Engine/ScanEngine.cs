using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading.Channels;
using WindGird.UI.Models;
using WindGird.UI.Services.Pe;
using WindGird.UI.Services.Security;

namespace WindGird.UI.Services.Engine;

public enum ScanMode
{
    Smart = 0,
    FullDisk = 1,
    Partition = 2,
    Custom = 3
}

public sealed class ScanRoot
{
    public string Label { get; init; } = string.Empty;
    public string Path { get; init; } = string.Empty;
    public string Glyph { get; init; } = string.Empty;
    public bool Exists => Directory.Exists(Path);
}

public sealed class ScanRequest
{
    public ScanMode Mode { get; init; } = ScanMode.Smart;
    public List<string> CustomPaths { get; init; } = [];
    public List<string> Drives { get; init; } = [];
    public string ModelId { get; init; } = "speedy";
    public InferenceStrength Strength { get; init; } = InferenceStrength.Balanced;
    public double Threshold { get; init; } = 0.90;
    public bool EnableOverlay { get; init; } = true;
    public bool EnableEntropy { get; init; } = true;
    public bool EnableArchive { get; init; } = true;

    /// <summary>沙箱检测：模型未命中但熵值 / 高危 API 字符串 / 叠加引擎判可疑时，送沙箱复核并由沙箱结果决定是否隔离。</summary>
    public bool EnableSandbox { get; init; } = true;

    /// <summary>沙箱观察窗口（毫秒）。</summary>
    public int SandboxTimeoutMs { get; init; } = 6000;

    /// <summary>自定义扫描时把干净文件也列出来；目录级扫描只列命中与可疑项。</summary>
    public bool ShowClean { get; init; }

    /// <summary>增量扫描缓存：同模型/阈值/策略下，未变化的干净文件直接跳过重复推理。</summary>
    public bool EnableCache { get; init; } = true;
}

public sealed class ScanFinding
{
    public string Path { get; set; } = string.Empty;
    public string DisplayPath { get; set; } = string.Empty;
    public string ContainerPath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public long SizeBytes { get; set; }

    /// <summary>malicious / suspicious / clean / trusted / skipped</summary>
    public string Verdict { get; set; } = "clean";
    public double Score { get; set; }
    public double Threshold { get; set; }
    public long ElapsedMs { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string Note { get; set; } = string.Empty;
    public string ModelName { get; set; } = string.Empty;
    /// <summary>V1.5.0 OneSync 病毒家族判定（恶意时填写）。</summary>
    public string Family { get; set; } = string.Empty;
    public int FamilyConfidence { get; set; }
    public List<string> Tags { get; set; } = [];
    public bool IsPe { get; set; }
    public DateTime Time { get; set; } = DateTime.Now;

    /// <summary>none / malicious / suspicious / clean</summary>
    public string SandboxVerdict { get; set; } = "none";
    public int SandboxScore { get; set; }
    public string SandboxSummary { get; set; } = string.Empty;

    /// <summary>沙箱判定恶意后已自动加密隔离原文件。</summary>
    public bool AutoQuarantined { get; set; }

    /// <summary>检测依据明细（模型分、熵值、API、签名、叠加数据、沙箱等），供结果详情页展示。</summary>
    public List<ScanEvidence> Evidence { get; set; } = [];

    public bool InArchive => !string.IsNullOrEmpty(ContainerPath);
}

public sealed class ScanEvidence
{
    public string Label { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
}

public sealed class InferenceLogEntry
{
    public DateTime Time { get; set; } = DateTime.Now;
    public string Kind { get; set; } = "推理";
    public string FileName { get; set; } = string.Empty;
    public string ScoreText { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;

    /// <summary>clean / malicious / suspicious / trusted / info</summary>
    public string Verdict { get; set; } = "info";
    public long ElapsedMs { get; set; }
}

public sealed class ScanProgress
{
    public string Stage { get; set; } = string.Empty;
    public int TotalFiles { get; set; }
    public int FilesScanned { get; set; }
    public int Threats { get; set; }
    public int Suspicious { get; set; }
    public int Skipped { get; set; }
    public int Errors { get; set; }
    public int Archives { get; set; }
    public int CacheHits { get; set; }
    public string CurrentFile { get; set; } = string.Empty;
    public TimeSpan Elapsed { get; set; }

    public double Percent => TotalFiles > 0 ? Math.Min(100.0, FilesScanned * 100.0 / TotalFiles) : 0;
    public double FilesPerSecond => Elapsed.TotalSeconds > 0.05 ? FilesScanned / Elapsed.TotalSeconds : 0;
}

public sealed class ScanSummary
{
    public ScanMode Mode { get; set; }
    public string ModelName { get; set; } = string.Empty;
    public string StrengthName { get; set; } = string.Empty;
    public int TotalFiles { get; set; }
    public int FilesScanned { get; set; }
    public int Skipped { get; set; }
    public int Errors { get; set; }
    public int Malicious { get; set; }
    public int Suspicious { get; set; }
    public int Trusted { get; set; }
    public int Archives { get; set; }
    public int OverlayHits { get; set; }
    public int MacroHits { get; set; }
    public int EntropyHits { get; set; }
    public int SandboxRuns { get; set; }
    public int SandboxConfirmed { get; set; }
    public int SandboxQuarantined { get; set; }
    public int CacheHits { get; set; }
    public TimeSpan Elapsed { get; set; }
    public bool Canceled { get; set; }
    public string Error { get; set; } = string.Empty;
}

/// <summary>
/// 多线程扫描引擎：生产者枚举文件 → 有界 Channel → 多个工作线程并行分析。
/// 单个文件的分析链路：扩展名/魔数分类 → PE 走模型推理；图片/PDF/Office 走叠加数据 + 熵值 + 内嵌 PE；
/// 压缩包用内嵌 7-Zip 解包后递归扫描包内文件。
/// </summary>
public sealed class ScanEngine
{
    private static readonly HashSet<string> PeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv", ".efi", ".com", ".ax", ".mui", ".ime", ".tsp"
    };

    private static readonly HashSet<string> SkipDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "$Recycle.Bin", "System Volume Information", "WinSxS", "$WinREAgent", "Config.Msi"
    };

    internal const long MaxPeBytes = 256L * 1024 * 1024;
    internal const long MaxDocBytes = 128L * 1024 * 1024;

    private readonly ScanRequest _req;
    private readonly ModelOption _model;
    private readonly StrengthOption _strength;
    private readonly string _modelShort;
    private readonly Action<ScanFinding> _onFinding;
    private readonly Action<InferenceLogEntry> _onLog;
    private readonly Action<ScanProgress> _onProgress;
    private readonly Stopwatch _sw = new();
    private readonly object _historyGate = new();

    private int _totalFiles, _filesScanned, _threats, _suspicious, _skipped, _errors;
    private int _archives, _overlayHits, _macroHits, _entropyHits, _trusted;
    private int _sandboxRuns, _sandboxConfirmed, _sandboxQuarantined;
    private int _cacheHits;
    private int _loggedErrors;
    private string _currentFile = string.Empty;
    private long _lastProgressTick;

    private ScanEngine(
        ScanRequest req,
        Action<ScanFinding> onFinding,
        Action<InferenceLogEntry> onLog,
        Action<ScanProgress> onProgress)
    {
        _req = req;
        _model = ModelCatalog.Get(req.ModelId);
        _strength = ModelCatalog.GetStrength(req.Strength);
        _modelShort = "V" + _model.Id;
        _onFinding = onFinding;
        _onLog = onLog;
        _onProgress = onProgress;
    }

    public static async Task<ScanSummary> RunAsync(
        ScanRequest req,
        Action<ScanFinding> onFinding,
        Action<InferenceLogEntry> onLog,
        Action<ScanProgress> onProgress,
        CancellationToken ct)
    {
        var engine = new ScanEngine(req, onFinding, onLog, onProgress);
        return await engine.RunCoreAsync(ct).ConfigureAwait(false);
    }

    // ================= 扫描范围 =================

    /// <summary>智能扫描覆盖的系统关键目录 + 下载 + 桌面。</summary>
    public static List<ScanRoot> GetSmartRoots()
    {
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var system = Path.Combine(win, "System32");
        var temp = Path.Combine(win, "Temp");

        var roots = new List<ScanRoot>
        {
            new() { Label = "System32", Path = system, Glyph = "\uE7F4" },
            new() { Label = "SysWOW64", Path = Path.Combine(win, "SysWOW64"), Glyph = "\uE7F4" },
            new() { Label = "驱动目录", Path = Path.Combine(system, "drivers"), Glyph = "\uE7F4" },
            new() { Label = "Windows\\Temp", Path = temp, Glyph = "\uE7F4" },
            new() { Label = "启动项（用户）", Path = Environment.GetFolderPath(Environment.SpecialFolder.Startup), Glyph = "\uE7F4" },
            new() { Label = "启动项（公共）", Path = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), Glyph = "\uE7F4" },
            new() { Label = "桌面", Path = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Glyph = "\uE8FC" },
            new() { Label = "下载", Path = Path.Combine(user, "Downloads"), Glyph = "\uE896" }
        };

        return roots;
    }

    /// <summary>本机可用分区（固定盘 + 可移动盘）。</summary>
    public static List<DriveInfo> GetDrives()
    {
        var list = new List<DriveInfo>();
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady)
                    {
                        continue;
                    }

                    if (d.DriveType is DriveType.Fixed or DriveType.Removable)
                    {
                        list.Add(d);
                    }
                }
                catch
                {
                    // 单个分区读取失败跳过
                }
            }
        }
        catch
        {
            // 枚举失败返回空
        }

        return list;
    }

    public static bool IsPeExtension(string ext) => PeExtensions.Contains(ext);

    private static bool IsTargetExtension(string path)
    {
        var ext = Path.GetExtension(path);
        if (ext.Length == 0)
        {
            return false;
        }

        return PeExtensions.Contains(ext) || OverlayAnalyzer.IsSupported(ext) || ArchiveScanner.IsArchive(ext);
    }

    // ================= 主流程 =================

    private async Task<ScanSummary> RunCoreAsync(CancellationToken ct)
    {
        _sw.Start();
        try
        {
            var workers = _strength.Workers;
            // 多工作线程并行时，每个 ONNX 会话只留 1 个 intra-op 线程，避免线程过度订阅
            var intra = workers <= 1 ? Math.Max(1, Environment.ProcessorCount / 2) : 1;
            LocalScanner.Instance.Configure(_model.FileName, intra);

            EmitProgress("正在枚举文件…", force: true);
            var enumSw = Stopwatch.StartNew();
            var items = await Task.Run(() => BuildWorkItems(ct), ct).ConfigureAwait(false);
            enumSw.Stop();

            // 两阶段扫描：先枚举全部目标文件，再批量完成签名信任筛选，只把未排除文件送入分析线程。
            // 这样不会在模型分析中途逐个做 WinVerifyTrust（HDD 上随机读会严重拖速），且筛选并发度不受推理强度影响。
            var trustedItems = new List<(WorkItem Item, string Signer)>();
            if (items.Count > 0 && AppSettings.Current.TrustSignedPublisher)
            {
                items = await PrefilterTrustedSignaturesAsync(items, trustedItems, ct).ConfigureAwait(false);
            }

            if (trustedItems.Count > 0)
            {
                _trusted += trustedItems.Count;
                Log("签名", $"{trustedItems.Count} 个文件", string.Empty,
                    $"批量签名筛选：{trustedItems.Count} 个受信任发布者签名文件已提前跳过（枚举 {enumSw.ElapsedMilliseconds}ms）",
                    "trusted", enumSw.ElapsedMilliseconds);
                if (_req.ShowClean)
                {
                    foreach (var (item, signer) in trustedItems)
                    {
                        try
                        {
                            var fi = new FileInfo(item.Path);
                            var display = DisplayOf(item);
                            var name = Path.GetFileName(item.Path);
                            var finding = MakeFinding(item, name, display, fi.Exists ? fi.Length : 0, "trusted", 0,
                                $"该文件由受信任发布者签名（{(string.IsNullOrEmpty(signer) ? "Microsoft / WindGird" : signer)}），已跳过模型判定。", ["签名信任"]);
                            EmitFinding(finding);
                        }
                        catch
                        {
                            // 单条展示失败不影响扫描
                        }
                    }
                }
            }

            _totalFiles = items.Count;
            _filesScanned = 0;
            EmitProgress($"枚举完成：{items.Count} 个待扫描文件" + (trustedItems.Count > 0 ? $"（已排除 {trustedItems.Count} 个受信任签名文件）…" : "…"), force: true);

            var channel = Channel.CreateBounded<WorkItem>(new BoundedChannelOptions(Math.Max(32, workers * 8))
            {
                SingleWriter = true,
                FullMode = BoundedChannelFullMode.Wait
            });

            var producer = Task.Run(async () =>
            {
                try
                {
                    foreach (var it in items)
                    {
                        ct.ThrowIfCancellationRequested();
                        await channel.Writer.WriteAsync(it, ct).ConfigureAwait(false);
                    }
                }
                finally
                {
                    channel.Writer.TryComplete();
                }
            }, ct);

            var workerTasks = new Task[workers];
            for (var i = 0; i < workers; i++)
            {
                workerTasks[i] = Task.Run(() => WorkerLoopAsync(channel.Reader, ct), ct);
            }

            try
            {
                await Task.WhenAll(workerTasks).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // 取消：等生产者收尾即可
            }

            try
            {
                await producer.ConfigureAwait(false);
            }
            catch
            {
                // ignore
            }
        }
        finally
        {
            _sw.Stop();
        }

        var canceled = ct.IsCancellationRequested;
        EmitProgress(canceled ? "扫描已取消" : "扫描完成", force: true);

        var summary = new ScanSummary
        {
            Mode = _req.Mode,
            ModelName = _model.Name,
            StrengthName = _strength.Name,
            TotalFiles = Math.Max(_totalFiles, _filesScanned),
            FilesScanned = _filesScanned,
            Skipped = _skipped,
            Errors = _errors,
            Malicious = _threats,
            Suspicious = _suspicious,
            Trusted = _trusted,
            Archives = _archives,
            OverlayHits = _overlayHits,
            MacroHits = _macroHits,
            EntropyHits = _entropyHits,
            SandboxRuns = _sandboxRuns,
            SandboxConfirmed = _sandboxConfirmed,
            SandboxQuarantined = _sandboxQuarantined,
            CacheHits = _cacheHits,
            Elapsed = _sw.Elapsed,
            Canceled = canceled
        };

        ScanCache.Save();
        AuditLog.Write("scan", "session", true,
            $"mode={_req.Mode} model={_model.Id} strength={_strength.Level} scanned={summary.FilesScanned} mal={summary.Malicious} sus={summary.Suspicious} skip={summary.Skipped} err={summary.Errors} cache={summary.CacheHits} sandbox={summary.SandboxRuns}/{summary.SandboxConfirmed}/{summary.SandboxQuarantined} ms={(long)summary.Elapsed.TotalMilliseconds}");

        return summary;
    }

    private async Task WorkerLoopAsync(ChannelReader<WorkItem> reader, CancellationToken ct)
    {
        try
        {
            await foreach (var item in reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                ct.ThrowIfCancellationRequested();
                await ScanOneAsync(item, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // 正常取消
        }
    }

    private sealed class WorkItem
    {
        public string Path { get; init; } = string.Empty;
        public string ContainerChain { get; init; } = string.Empty;
        public string ContainerPath { get; init; } = string.Empty;
        public int Depth { get; init; }
        public bool Force { get; init; }
    }

    private string DisplayOf(WorkItem item) =>
        string.IsNullOrEmpty(item.ContainerChain) ? item.Path : item.ContainerChain;

    private string CachePolicy =>
        $"v1|{_req.EnableOverlay}|{_req.EnableEntropy}|{_req.EnableArchive}|{_req.EnableSandbox}|{_req.SandboxTimeoutMs}";

    private void TryCacheClean(WorkItem item, FileInfo fi, double score, string sha)
    {
        if (!_req.EnableCache || item.Depth != 0 || !string.IsNullOrEmpty(item.ContainerPath) || item.Force)
        {
            return;
        }

        try
        {
            ScanCache.PutClean(item.Path, fi.Length, fi.LastWriteTimeUtc.Ticks,
                _model.Id, _req.Threshold, CachePolicy, score, sha);
        }
        catch
        {
            // 缓存写入失败不影响扫描
        }
    }

    private async Task ScanOneAsync(WorkItem item, CancellationToken ct)
    {
        Interlocked.Exchange(ref _currentFile, DisplayOf(item));
        try
        {
            await AnalyzeAsync(item, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _errors);
            if (Interlocked.Increment(ref _loggedErrors) <= 20)
            {
                Log("系统", Path.GetFileName(item.Path), string.Empty, "读取失败：" + ex.Message, "info", 0);
            }
        }
        finally
        {
            Interlocked.Increment(ref _filesScanned);
            EmitProgress(null, false);
        }
    }

    private async Task AnalyzeAsync(WorkItem item, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var path = item.Path;
        var ext = Path.GetExtension(path).ToLowerInvariant();
        var name = Path.GetFileName(path);
        var display = DisplayOf(item);

        FileInfo fi;
        long size;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists)
            {
                Interlocked.Increment(ref _skipped);
                return;
            }

            size = fi.Length;
        }
        catch
        {
            Interlocked.Increment(ref _skipped);
            return;
        }

        if (size == 0)
        {
            Interlocked.Increment(ref _skipped);
            return;
        }

        var isArchive = ArchiveScanner.IsArchive(ext);
        var isDoc = OverlayAnalyzer.IsSupported(ext);
        var isPeExt = PeExtensions.Contains(ext);

        // 0) 增量缓存：只对磁盘上的顶层、未变化的干净文件生效；压缩包 / 压缩包内文件 / 单文件强制扫描不走缓存
        if (_req.EnableCache && item.Depth == 0 && string.IsNullOrEmpty(item.ContainerPath) && !item.Force && !isArchive)
        {
            try
            {
                if (ScanCache.TryGetClean(path, size, fi.LastWriteTimeUtc.Ticks, _model.Id, _req.Threshold, CachePolicy, out var cached))
                {
                    Interlocked.Increment(ref _cacheHits);
                    if (_req.ShowClean)
                    {
                        var hit = MakeFinding(item, name, display, size, "clean", cached.Score,
                            $"增量缓存命中：文件未变化，且上次在 {_model.Name}（阈值 {_req.Threshold:0.000000}）下判定安全，已跳过重复推理。",
                            ["增量缓存"]);
                        hit.Sha256 = cached.Sha256;
                        EmitFinding(hit);
                    }

                    return;
                }
            }
            catch
            {
                // 缓存读取失败时照常走完整分析
            }
        }

        // 1) 压缩包：解包后递归
        if (isArchive)
        {
            if (_req.EnableArchive && item.Depth < _strength.ArchiveDepth && ArchiveScanner.IsAvailable)
            {
                await AnalyzeArchiveAsync(item, fi, name, display, ct).ConfigureAwait(false);
            }
            else
            {
                Interlocked.Increment(ref _skipped);
                if (item.Force)
                {
                    var why = !_req.EnableArchive
                        ? "压缩包扫描已在设置中关闭"
                        : !ArchiveScanner.IsAvailable
                            ? "未找到内嵌的 7z.exe，无法解包"
                            : $"已解包 {item.Depth} 层，达到当前推理强度的上限";
                    Log("解包", name, string.Empty, why, "info", 0);
                    EmitFinding(MakeFinding(item, name, display, size, "skipped", 0, why, ["压缩包"]));
                }
            }

            return;
        }

        // 2) 可执行文件（按扩展名，或自定义扫描里的任意文件）
        if (isPeExt || item.Force)
        {
            if (size > MaxPeBytes)
            {
                Interlocked.Increment(ref _skipped);
                if (item.Force)
                {
                    EmitFinding(MakeFinding(item, name, display, size, "skipped", 0, $"文件过大（{HistoryEntry.FormatSize(size)}），超过 {HistoryEntry.FormatSize(MaxPeBytes)} 分析上限", []));
                }

                return;
            }

            var data = TryRead(path, MaxPeBytes, out var readError);
            if (data is null)
            {
                if (readError is not null)
                {
                    Interlocked.Increment(ref _errors);
                    if (item.Force)
                    {
                        EmitFinding(MakeFinding(item, name, display, size, "skipped", 0, "无法读取：" + readError, []));
                    }
                }

                return;
            }

            if (PeExtractor.IsPe(data))
            {
                AnalyzePe(item, data, fi, name, display, ct);
                return;
            }

            if (isDoc)
            {
                if (data.Length <= MaxDocBytes)
                {
                    AnalyzeDocument(item, data, fi, name, display, ct);
                }
                else
                {
                    Interlocked.Increment(ref _skipped);
                }

                return;
            }

            if (item.Force)
            {
                AnalyzeGeneric(item, data, fi, name, display, ct);
            }
            else
            {
                // 扩展名是 PE 但文件头不是 MZ：伪装/损坏文件，跳过
                Interlocked.Increment(ref _skipped);
            }

            return;
        }

        // 3) 图片 / PDF / Office 文档：叠加数据 + 宏 + 内嵌 PE + 熵值
        if (isDoc)
        {
            if (!_req.EnableOverlay && !_req.EnableEntropy)
            {
                Interlocked.Increment(ref _skipped);
                return;
            }

            if (size > MaxDocBytes)
            {
                Interlocked.Increment(ref _skipped);
                if (item.Force)
                {
                    EmitFinding(MakeFinding(item, name, display, size, "skipped", 0, $"文件过大（{HistoryEntry.FormatSize(size)}），超过 {HistoryEntry.FormatSize(MaxDocBytes)} 分析上限", []));
                }

                return;
            }

            var docData = TryRead(path, MaxDocBytes, out var docErr);
            if (docData is null)
            {
                if (docErr is not null)
                {
                    Interlocked.Increment(ref _errors);
                    if (item.Force)
                    {
                        EmitFinding(MakeFinding(item, name, display, size, "skipped", 0, "无法读取：" + docErr, []));
                    }
                }

                return;
            }

            AnalyzeDocument(item, docData, fi, name, display, ct);
            return;
        }

        // 4) 其它类型不读盘
        Interlocked.Increment(ref _skipped);
    }

    // ================= PE 推理 =================

    private void AnalyzePe(WorkItem item, byte[] data, FileInfo fi, string name, string display, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();

        // 发布者签名信任（仅磁盘上的原始文件；压缩包内的临时文件不做）
        if (item.Depth == 0 && string.IsNullOrEmpty(item.ContainerPath) &&
            AppSettings.Current.TrustSignedPublisher &&
            AuthenticodeTrust.IsTrustedPublisher(item.Path, AppSettings.Current.TrustedPublisherThumbprint, out var signer))
        {
            Interlocked.Increment(ref _trusted);
            sw.Stop();
            Log("推理", name, string.Empty, $"发布者签名信任（{signer}），跳过模型", "trusted", sw.ElapsedMilliseconds);
            if (_req.ShowClean)
            {
                var trustedFinding = MakeFinding(item, name, display, fi.Length, "trusted", 0,
                    $"该文件由受信任发布者签名（{signer}），已跳过模型判定。", ["签名信任"]);
                trustedFinding.Sha256 = AuthenticodeTrust.ComputeSha256(item.Path);
                EmitFinding(trustedFinding);
            }

            return;
        }

        // 信任区放行：所有扫描模式都生效；直接用已经读入的字节算哈希，不额外读盘。
        if (item.Depth == 0 && string.IsNullOrEmpty(item.ContainerPath) &&
            AppSettings.Current.SkipTrustedScan && TrustStore.HasAny)
        {
            try
            {
                var sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
                if (TrustStore.IsTrusted(sha, item.Path))
                {
                    Interlocked.Increment(ref _trusted);
                    sw.Stop();
                    Log("推理", name, string.Empty, "命中信任区，已跳过推理", "trusted", sw.ElapsedMilliseconds);
                    var f = MakeFinding(item, name, display, fi.Length, "trusted", 0, "该文件哈希已在信任区，按设置直接放行。", ["信任区"]);
                    f.Sha256 = sha;
                    EmitFinding(f);
                    return;
                }
            }
            catch
            {
                // 哈希失败照常扫描
            }
        }

        ScanOutcome outcome;
        try
        {
            outcome = LocalScanner.Instance.ScanBytes(data, _req.Threshold, ct);
        }
        catch (NotPeFileException)
        {
            Interlocked.Increment(ref _skipped);
            return;
        }

        sw.Stop();

        var tags = new List<string>();

        // 熵值引擎
        var entropyLooksPacked = false;
        EntropyResult? entropyReport = null;
        if (_req.EnableEntropy && data.Length <= 64 * 1024 * 1024)
        {
            entropyReport = EntropyAnalyzer.Analyze(data);
            entropyLooksPacked = entropyReport.LooksPacked;
            if (entropyLooksPacked)
            {
                tags.Add($"高熵 {entropyReport.Overall:0.00}（疑似加壳/加密）");
                Interlocked.Increment(ref _entropyHits);
            }
        }

        // 高危 API 字符串引擎（随沙箱检测一起启用）
        ApiStringReport? api = null;
        if (_req.EnableSandbox)
        {
            api = ApiStringAnalyzer.Analyze(data);
            if (api.IsSuspicious)
            {
                tags.Add($"高危 API 字符串 {api.Score} 分");
            }
        }

        var modelMalicious = outcome.IsMalicious;

        // 模型没认出来 + 启发式引擎命中 → 移交沙箱复核
        SandboxResult? sb = null;
        if (!modelMalicious && _req.EnableSandbox && (entropyLooksPacked || api?.IsSuspicious == true))
        {
            var triggers = new List<string>();
            if (entropyLooksPacked)
            {
                triggers.Add("熵值引擎判定疑似加壳 / 加密");
            }

            if (api is { IsSuspicious: true })
            {
                triggers.Add("高危 API 字符串引擎命中（" + string.Join(" / ", api.Categories) + "）");
            }

            Log("启发", name,
                api is { IsSuspicious: true } ? $"API {api.Score} 分" : "高熵",
                $"模型未命中（score {outcome.Score:0.0000}，阈值 {outcome.Threshold:0.000000}），但{string.Join("，且", triggers)} → 移交沙箱复核",
                "suspicious", 0);

            sb = InvokeSandbox(item, data, name, ct, allowDiskSource: true);
        }

        var verdict = modelMalicious
            ? "malicious"
            : sb?.IsMalicious == true
                ? "malicious"
                : sb?.IsSuspicious == true
                    ? "suspicious"
                    : "clean";

        if (verdict == "malicious")
        {
            Interlocked.Increment(ref _threats);
        }
        else if (verdict == "suspicious")
        {
            Interlocked.Increment(ref _suspicious);
        }

        var finding = MakeFinding(item, name, display, fi.Length, verdict,
            outcome.Score, string.Empty, tags);
        finding.Threshold = outcome.Threshold;
        finding.Sha256 = outcome.Sha256;
        finding.ElapsedMs = sw.ElapsedMilliseconds;
        finding.IsPe = true;
        finding.ModelName = _model.Name;
        if (verdict != "clean" && !string.IsNullOrEmpty(outcome.Family))
        {
            finding.Family = outcome.Family;
            finding.FamilyConfidence = outcome.FamilyConfidence;
        }

        if (verdict != "clean" || _req.ShowClean)
        {
            finding.Evidence = BuildPeEvidence(item, outcome, entropyReport, api, modelMalicious);
        }

        if (outcome.Score >= outcome.Threshold - 0.02 && outcome.Score < outcome.Threshold)
        {
            finding.Note = $"恶意概率 {outcome.Score:0.000000} 非常接近判定阈值 {outcome.Threshold:0.000000}，建议结合文件来源判断。";
        }

        Log("推理", name, $"score {outcome.Score:0.0000}", $"{_modelShort} · {(modelMalicious ? "命中阈值" : "未命中")}", modelMalicious ? "malicious" : "clean", sw.ElapsedMilliseconds);

        if (sb is not null)
        {
            ApplySandbox(finding, sb);
        }

        if (verdict == "clean")
        {
            TryCacheClean(item, fi, outcome.Score, outcome.Sha256);
        }

        if (verdict != "clean")
        {
            EmitFinding(finding);
            if (verdict == "malicious")
            {
                AddHistory(finding, "malicious", outcome.Score, outcome.Sha256, fi.Length, sw.ElapsedMilliseconds);
            }
        }
        else if (_req.ShowClean)
        {
            EmitFinding(finding);
        }
    }

    private List<ScanEvidence> BuildPeEvidence(WorkItem item, ScanOutcome outcome, EntropyResult? entropy, ApiStringReport? api, bool modelMalicious)
    {
        var list = new List<ScanEvidence>
        {
            new()
            {
                Label = "模型判定",
                Value = $"{_model.Name} · 恶意概率 {outcome.Score:0.000000}",
                Detail = $"判定阈值 {outcome.Threshold:0.000000} · {(modelMalicious ? "已达到阈值" : "未达到阈值")}"
            }
        };

        if (!string.IsNullOrEmpty(outcome.Family))
        {
            list.Add(new ScanEvidence
            {
                Label = "病毒家族",
                Value = $"{outcome.Family}（置信度 {outcome.FamilyConfidence}%）",
                Detail = "OneSync 家族判定模型根据 PE 特征、高危 API 与熵值静默标注，不改变模型原有判定。"
            });
        }

        if (entropy is not null)
        {
            list.Add(new ScanEvidence
            {
                Label = "熵值分析",
                Value = entropy.LooksPacked
                    ? $"高熵 {entropy.Overall:0.00}（疑似加壳 / 加密）"
                    : $"熵值 {entropy.Overall:0.00}（正常范围）",
                Detail = entropy.MaxWindow > entropy.Overall + 0.05
                    ? $"局部峰值 {entropy.MaxWindow:0.00} · 高熵窗口 {entropy.HighWindows}/{entropy.Windows}"
                    : $"高熵窗口 {entropy.HighWindows}/{entropy.Windows}"
            });
        }

        if (api is not null)
        {
            list.Add(new ScanEvidence
            {
                Label = "高危 API / 命令",
                Value = api.IsSuspicious ? $"命中 {api.Score} 分" : "未命中高危规则",
                Detail = api.Summary
            });
        }

        if (item.Depth == 0 && string.IsNullOrEmpty(item.ContainerPath) && File.Exists(item.Path))
        {
            try
            {
                var sig = AuthenticodeTrust.Describe(item.Path, AppSettings.Current.TrustedPublisherThumbprint);
                list.Add(new ScanEvidence
                {
                    Label = "发布者签名",
                    Value = sig.Signed
                        ? sig.Pinned ? "已签名（受信任发布者）" : "已签名（第三方发布者）"
                        : "无签名或签名无效",
                    Detail = sig.Signed
                        ? $"签名者：{ShortText(sig.Subject, 120)}"
                        : "未通过 Authenticode 签名校验"
                });
            }
            catch
            {
                // 签名描述失败不影响详情展示
            }
        }

        return list;
    }

    private static string ShortText(string text, int max) =>
        string.IsNullOrEmpty(text) || text.Length <= max ? text : text[..(max - 1)] + "…";

    // ================= 文档 / 图片 叠加检测 =================

    private void AnalyzeDocument(WorkItem item, byte[] data, FileInfo fi, string name, string display, CancellationToken ct)
    {
        if (!_req.EnableOverlay)
        {
            // 只开了熵值：整文件熵值检测
            var entropyOnly = _req.EnableEntropy ? EntropyAnalyzer.Analyze(data) : null;
            if (entropyOnly is { LooksPacked: true })
            {
                Interlocked.Increment(ref _entropyHits);
                var e = entropyOnly.Overall;
                var sf = MakeFinding(item, name, display, fi.Length, "suspicious", 0, $"高熵文件（整体熵 {e:0.00}），疑似加密/压缩载荷。", [$"高熵 {e:0.00}"]);
                sf.Evidence.Add(new ScanEvidence
                {
                    Label = "熵值分析",
                    Value = $"高熵 {entropyOnly.Overall:0.00}（疑似加壳 / 加密）",
                    Detail = $"局部峰值 {entropyOnly.MaxWindow:0.00} · 高熵窗口 {entropyOnly.HighWindows}/{entropyOnly.Windows}；未启用叠加扫描"
                });
                Log("熵值", name, string.Empty, "高熵文件，疑似加密/压缩载荷 → " + (_req.EnableSandbox ? "移交沙箱复核" : "标记可疑"), "suspicious", 0);

                if (_req.EnableSandbox)
                {
                    var sbOnly = InvokeSandbox(item, data, name, ct);
                    if (sbOnly.IsMalicious)
                    {
                        sf.Verdict = "malicious";
                        Interlocked.Increment(ref _threats);
                    }
                    else
                    {
                        Interlocked.Increment(ref _suspicious);
                    }

                    ApplySandbox(sf, sbOnly);
                    EmitFinding(sf);
                }
                else
                {
                    Interlocked.Increment(ref _suspicious);
                    EmitFinding(sf);
                }
            }
            else if (_req.ShowClean)
            {
                EmitFinding(MakeFinding(item, name, display, fi.Length, "clean", 0, "未启用叠加扫描，未发现异常。", []));
            }
            else
            {
                TryCacheClean(item, fi, 0, string.Empty);
            }

            return;
        }

        var report = OverlayAnalyzer.Analyze(data, name);
        var tags = report.Tags();
        if (report.HasOverlay)
        {
            Interlocked.Increment(ref _overlayHits);
        }

        if (report.MacroEnabled)
        {
            Interlocked.Increment(ref _macroHits);
        }

        var verdict = "clean";
        var score = 0.0;
        var sha = string.Empty;
        var modelUsed = string.Empty;
        var note = report.Describe();
        long elapsed = 0;
        SandboxResult? sb = null;
        ScanOutcome? embeddedOutcome = null;
        ApiStringReport? embeddedApi = null;

        if (report.EmbeddedPeOffset >= 0)
        {
            var embedded = data.AsSpan(report.EmbeddedPeOffset).ToArray();
            if (PeExtractor.IsPe(embedded))
            {
                var sw = Stopwatch.StartNew();
                ScanOutcome outcome;
                try
                {
                    outcome = LocalScanner.Instance.ScanBytes(embedded, _req.Threshold, ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    outcome = new ScanOutcome { Verdict = "clean", Score = 0, Threshold = _req.Threshold };
                }

                sw.Stop();
                elapsed = sw.ElapsedMilliseconds;
                embeddedOutcome = outcome;
                score = outcome.Score;
                sha = outcome.Sha256;
                modelUsed = _model.Name;
                Log("推理", name + " › 内嵌PE", $"score {outcome.Score:0.0000}", $"{_modelShort} · 叠加数据内嵌可执行文件", outcome.IsMalicious ? "malicious" : "clean", elapsed);

                if (outcome.IsMalicious)
                {
                    verdict = "malicious";
                    tags.Insert(0, "内嵌 PE 命中");
                    note = report.Describe() + $"；内嵌 PE 恶意概率 {outcome.Score:0.000000}（阈值 {outcome.Threshold:0.000000}）";
                }
                else
                {
                    verdict = "suspicious";
                    tags.Insert(0, "内嵌 PE 未命中");
                    note = report.Describe() + $"；内嵌 PE 模型分 {outcome.Score:0.000000} 未达阈值，但正常图片 / 文档不会携带可执行文件，强烈建议核实来源";

                    // 叠加数据引擎已经判定可疑，模型又没认出来 → 直接把内嵌 PE 扔进沙箱跑
                    if (_req.EnableSandbox)
                    {
                        var api = ApiStringAnalyzer.Analyze(embedded);
                        embeddedApi = api;
                        if (api.IsSuspicious)
                        {
                            tags.Add($"高危 API 字符串 {api.Score} 分");
                        }

                        Log("启发", name + " › 内嵌PE",
                            api.IsSuspicious ? $"API {api.Score} 分" : "叠加可疑",
                            $"叠加数据引擎发现内嵌 PE，模型未命中（score {outcome.Score:0.0000}）→ 移交沙箱复核",
                            "suspicious", 0);
                        sb = InvokeSandbox(item, embedded, name + "_embedded.exe", ct);
                        if (sb.IsMalicious)
                        {
                            verdict = "malicious";
                            tags.Insert(0, "内嵌 PE 沙箱确认恶意");
                            note = report.Describe() + $"；内嵌 PE 经沙箱复核确认恶意行为（{sb.Score} 分）";
                        }
                        else if (sb.IsSuspicious)
                        {
                            note = report.Describe() + $"；内嵌 PE 沙箱发现可疑行为（{sb.Score} 分），建议隔离原文件";
                        }
                    }
                }
            }
            else
            {
                verdict = "suspicious";
            }
        }
        else if (report.IsSuspicious)
        {
            verdict = "suspicious";
            tags.Insert(0, "叠加引擎可疑");
        }
        else if (report.HasOverlay && _req.EnableEntropy)
        {
            // 小尾巴（<512B）：只在熵值很高时提醒
            if (report.OverlaySize >= 256 && report.OverlayEntropy >= 7.6)
            {
                verdict = "suspicious";
                tags.Add("高熵附加数据");
                note = report.Describe() + "；附加数据接近随机分布，疑似加密载荷";
                Interlocked.Increment(ref _entropyHits);
            }
        }

        if (!_req.EnableEntropy && report.OverlayOffset > 0)
        {
            tags.RemoveAll(t => t.StartsWith("叠加熵", StringComparison.Ordinal));
        }

        // 叠加 / 宏 / PDF 主动内容判可疑、但没有可执行 PE 可跑（或内嵌 PE 还没验过）→ 静态沙箱复核（高危 API、宏自动执行、熵值）
        if (sb is null && verdict == "suspicious" && _req.EnableSandbox)
        {
            Log("启发", name, string.Empty, "叠加 / 文档检测引擎判定可疑，模型未命中 → 移交沙箱复核", "suspicious", 0);
            sb = InvokeSandbox(item, data, name, ct);
            if (sb.IsMalicious)
            {
                verdict = "malicious";
            }
        }

        if (verdict == "malicious")
        {
            Interlocked.Increment(ref _threats);
        }
        else if (verdict == "suspicious")
        {
            Interlocked.Increment(ref _suspicious);
        }

        var finding = MakeFinding(item, name, display, fi.Length, verdict, score, note, tags);
        finding.Sha256 = sha;
        finding.ModelName = modelUsed;
        finding.ElapsedMs = elapsed;
        finding.Evidence = BuildDocumentEvidence(report, embeddedOutcome, embeddedApi);

        if (sb is not null)
        {
            ApplySandbox(finding, sb);
        }

        if (verdict == "clean")
        {
            TryCacheClean(item, fi, score, sha);
        }

        if (verdict != "clean")
        {
            EmitFinding(finding);
            Log("叠加", name, string.Empty, note, verdict, elapsed);
            if (verdict == "malicious")
            {
                AddHistory(finding, "malicious", score, sha, fi.Length, elapsed);
            }
        }
        else if (_req.ShowClean)
        {
            EmitFinding(finding);
        }
    }
    private List<ScanEvidence> BuildDocumentEvidence(OverlayReport report, ScanOutcome? embeddedOutcome, ApiStringReport? embeddedApi)
    {
        var list = new List<ScanEvidence>();

        list.Add(new ScanEvidence
        {
            Label = "叠加数据",
            Value = report.HasOverlay
                ? $"尾部附加 {HistoryEntry.FormatSize(report.OverlaySize)} · 熵 {report.OverlayEntropy:0.00}（正常文件应在 {report.LogicalEnd} 字节结束）"
                : "未发现尾部附加数据"
        });

        list.Add(new ScanEvidence
        {
            Label = "内嵌可执行文件",
            Value = report.EmbeddedPeOffset >= 0
                ? $"发现内嵌 PE @0x{report.EmbeddedPeOffset:X} · {HistoryEntry.FormatSize(report.EmbeddedPeSize)}"
                : "未发现",
            Detail = embeddedOutcome is not null
                ? $"模型 {_model.Name} · 恶意概率 {embeddedOutcome.Score:0.000000} · 阈值 {embeddedOutcome.Threshold:0.000000} · {(embeddedOutcome.IsMalicious ? "命中阈值" : "未达到阈值")}"
                : string.Empty
        });

        if (embeddedApi is not null)
        {
            list.Add(new ScanEvidence
            {
                Label = "内嵌 PE 高危 API",
                Value = embeddedApi.IsSuspicious ? $"命中 {embeddedApi.Score} 分" : "未命中高危规则",
                Detail = embeddedApi.Summary
            });
        }

        list.Add(new ScanEvidence
        {
            Label = "宏 / PDF 主动内容",
            Value = report.MacroEnabled || report.HasActivePdfContent
                ? (report.MacroEnabled ? "检测到 VBA 宏工程" : string.Empty) +
                  (report.MacroEnabled && report.HasActivePdfContent ? " · " : string.Empty) +
                  (report.HasActivePdfContent ? $"PDF 主动内容：{report.PdfFlags}" : string.Empty)
                : "未发现",
            Detail = report.MacroEnabled && !string.IsNullOrEmpty(report.MacroDetail) ? report.MacroDetail : string.Empty
        });

        if (!string.IsNullOrEmpty(report.FileKind))
        {
            list.Add(new ScanEvidence { Label = "文件格式", Value = report.FileKind });
        }

        return list;
    }

    // ================= 通用文件（自定义扫描的非 PE/文档） =================

    private void AnalyzeGeneric(WorkItem item, byte[] data, FileInfo fi, string name, string display, CancellationToken ct)
    {
        var ext = Path.GetExtension(name).ToLowerInvariant();
        if (!_req.EnableEntropy || data.Length < 4096 || EntropyAnalyzer.IsCompressedContainer(ext))
        {
            if (_req.ShowClean)
            {
                EmitFinding(MakeFinding(item, name, display, fi.Length, "clean", 0,
                    "不是 PE / 图片 / 文档 / 压缩包，未做进一步分析。", ["其他文件"]));
            }

            return;
        }

        var entropy = EntropyAnalyzer.Analyze(data);
        if (entropy.LooksPacked)
        {
            Interlocked.Increment(ref _entropyHits);
            var f = MakeFinding(item, name, display, fi.Length, "suspicious", 0,
                $"高熵文件（整体熵 {entropy.Overall:0.00}，局部峰值 {entropy.MaxWindow:0.00}），疑似加密 / 压缩 / 加壳载荷。",
                [$"高熵 {entropy.Overall:0.00}"]);
            Log("熵值", name, string.Empty, "高熵文件，疑似加密/压缩载荷" + (_req.EnableSandbox ? " → 移交沙箱复核" : string.Empty), "suspicious", 0);

            if (_req.EnableSandbox)
            {
                var sb = InvokeSandbox(item, data, name, ct);
                if (sb.IsMalicious)
                {
                    f.Verdict = "malicious";
                    Interlocked.Increment(ref _threats);
                    AddHistory(f, "malicious", 0, string.Empty, fi.Length, sb.ElapsedMs);
                }
                else
                {
                    Interlocked.Increment(ref _suspicious);
                }

                ApplySandbox(f, sb);
                EmitFinding(f);
            }
            else
            {
                Interlocked.Increment(ref _suspicious);
                EmitFinding(f);
            }
        }
        else if (_req.ShowClean)
        {
            EmitFinding(MakeFinding(item, name, display, fi.Length, "clean", 0,
                $"熵值检测通过（整体熵 {entropy.Overall:0.00}）。", []));
        }
    }

    // ================= 沙箱复核 =================

    /// <summary>把样本送进沙箱并统一计数、写日志。allowDiskSource=true 时优先从原始路径复制样本进沙箱。</summary>
    private SandboxResult InvokeSandbox(WorkItem item, byte[] data, string name, CancellationToken ct, bool allowDiskSource = false)
    {
        Interlocked.Increment(ref _sandboxRuns);
        Log("沙箱", name, string.Empty, "开始沙箱检测…", "info", 0);

        var useDisk = allowDiskSource && item.Depth == 0 && string.IsNullOrEmpty(item.ContainerPath) && File.Exists(item.Path);
        SandboxResult result;
        var sw = Stopwatch.StartNew();
        try
        {
            result = SandboxService.RunBytes(data, name, _req.SandboxTimeoutMs, ct, preferDiskSource: useDisk ? item.Path : null);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            result = new SandboxResult
            {
                Verdict = "clean",
                Score = 0,
                Method = "static",
                Summary = "沙箱执行异常：" + ex.Message,
                Reasons = [ex.Message]
            };
        }

        sw.Stop();
        result.ElapsedMs = sw.ElapsedMilliseconds;
        if (result.IsMalicious)
        {
            Interlocked.Increment(ref _sandboxConfirmed);
        }

        var scoreText = result.Method == "dynamic"
            ? $"{result.Score} 分"
            : result.Score > 0 ? $"静态 {result.Score} 分" : "静态复核";
        var logVerdict = result.Verdict is "malicious" or "suspicious" or "clean" ? result.Verdict : "info";
        Log("沙箱", name, scoreText, result.Summary, logVerdict, result.ElapsedMs);
        return result;
    }

    /// <summary>把沙箱结果写回结果条目：恶意 → 自动隔离原文件；可疑 → 保留可疑；干净 → 标注未发现异常行为。</summary>
    private void ApplySandbox(ScanFinding finding, SandboxResult sb)
    {
        finding.SandboxVerdict = sb.Verdict;
        finding.SandboxScore = sb.Score;
        finding.SandboxSummary = sb.Summary;
        finding.Evidence.Add(new ScanEvidence
        {
            Label = "沙箱复核",
            Value = (sb.Method == "dynamic" ? "动态运行 " : "静态复核 ") + $"{sb.Score} 分 · {SandboxVerdictText(sb.Verdict)}",
            Detail = sb.Summary
        });

        var prefix = string.IsNullOrEmpty(finding.Note) ? string.Empty : finding.Note + "；";
        if (sb.IsMalicious)
        {
            finding.Tags.Add($"沙箱确认恶意 {sb.Score} 分");
            var id = TryAutoQuarantine(finding);
            finding.Note = string.IsNullOrEmpty(id)
                ? prefix + sb.Summary + "。沙箱判定恶意；该文件不在可隔离位置（压缩包内 / 临时文件 / 已被移动），请手动处理来源文件。"
                : prefix + sb.Summary + $"。沙箱判定恶意，已自动加密移入隔离区（{id}）。";
        }
        else if (sb.IsSuspicious)
        {
            finding.Tags.Add($"沙箱：可疑行为 {sb.Score} 分");
            finding.Note = prefix + sb.Summary + "。沙箱发现可疑行为，尚未达到自动隔离阈值，建议人工核实或手动隔离。";
        }
        else
        {
            finding.Tags.Add("沙箱未发现行为异常");
            finding.Note = prefix + sb.Summary + "。";
        }
    }

    private static string SandboxVerdictText(string verdict) => verdict switch
    {
        "malicious" => "确认恶意",
        "suspicious" => "发现可疑行为",
        "clean" => "未发现异常",
        _ => "无结论"
    };

    /// <summary>沙箱确认恶意后自动隔离磁盘上的原文件，返回隔离区条目 Id；不在磁盘 / 隔离失败返回 null。</summary>
    private string? TryAutoQuarantine(ScanFinding finding)
    {
        if (finding.AutoQuarantined)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(finding.ContainerPath) || !File.Exists(finding.Path))
        {
            return null;
        }

        // 系统目录内的文件绝不自动隔离（避免启发式误报破坏系统）
        var fullPath = Path.GetFullPath(finding.Path);
        foreach (var sysDir in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                     Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                     Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
                 })
        {
            if (!string.IsNullOrEmpty(sysDir) &&
                fullPath.StartsWith(sysDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
        }

        try
        {
            var entry = QuarantineStore.Quarantine(finding.Path, Math.Max(finding.Score, 0.90), "沙箱检测确认恶意行为，已自动隔离");
            finding.AutoQuarantined = true;
            Interlocked.Increment(ref _sandboxQuarantined);
            Log("隔离", finding.FileName, string.Empty, $"沙箱判定恶意，已自动加密移入隔离区（{entry.Id}）", "malicious", 0);
            return entry.Id;
        }
        catch (Exception ex)
        {
            Log("隔离", finding.FileName, string.Empty, "沙箱确认恶意但自动隔离失败：" + ex.Message, "suspicious", 0);
            return null;
        }
    }


    // ================= 压缩包解包递归 =================

    private async Task AnalyzeArchiveAsync(WorkItem item, FileInfo fi, string name, string display, CancellationToken ct)
    {
        Interlocked.Increment(ref _archives);

        var list = await ArchiveScanner.ListAsync(item.Path, ct).ConfigureAwait(false);
        if (!list.Ok)
        {
            Interlocked.Increment(ref _skipped);
            Log("解包", name, string.Empty, "压缩包解析失败：" + list.Error, "suspicious", 0);
            if (_req.ShowClean || item.Depth == 0)
            {
                EmitFinding(MakeFinding(item, name, display, fi.Length, "skipped", 0, "压缩包解析失败：" + list.Error, ["压缩包"]));
            }

            return;
        }

        if (list.HasEncryptedEntries)
        {
            Interlocked.Increment(ref _skipped);
            Log("解包", name, string.Empty, "加密压缩包（需要密码），已跳过解包扫描", "info", 0);
            if (_req.ShowClean)
            {
                EmitFinding(MakeFinding(item, name, display, fi.Length, "skipped", 0, "压缩包已加密（需要密码），无法解包扫描。", ["加密压缩包"]));
            }

            return;
        }

        if (list.FileCount == 0)
        {
            Interlocked.Increment(ref _skipped);
            return;
        }

        if (list.TotalBytes > _strength.ArchiveMaxBytes || list.FileCount > _strength.ArchiveMaxFiles)
        {
            Interlocked.Increment(ref _skipped);
            var msg = $"压缩包展开后过大（{HistoryEntry.FormatSize(list.TotalBytes)} / {list.FileCount} 个文件），超过当前推理强度的解包上限（{HistoryEntry.FormatSize(_strength.ArchiveMaxBytes)} / {_strength.ArchiveMaxFiles} 个文件）。";
            Log("解包", name, string.Empty, msg, "suspicious", 0);
            if (_req.ShowClean || item.Depth == 0)
            {
                EmitFinding(MakeFinding(item, name, display, fi.Length, "skipped", 0, msg, ["压缩包过大"]));
            }

            return;
        }

        var tempDir = Path.Combine(Path.GetTempPath(), "WindGird", "unpack", Guid.NewGuid().ToString("N"));
        try
        {
            var sw = Stopwatch.StartNew();
            var (ok, _, err) = await ArchiveScanner.ExtractAsync(item.Path, tempDir, ct).ConfigureAwait(false);
            sw.Stop();

            if (!ok)
            {
                Interlocked.Increment(ref _skipped);
                Log("解包", name, string.Empty, "解包失败：" + err, "suspicious", sw.ElapsedMilliseconds);
                if (_req.ShowClean)
                {
                    EmitFinding(MakeFinding(item, name, display, fi.Length, "skipped", 0, "7-Zip 解包失败：" + err, ["压缩包"]));
                }

                return;
            }

            Log("解包", name, string.Empty, $"解出 {list.FileCount} 个文件（{HistoryEntry.FormatSize(list.TotalBytes)}），开始扫描包内样本", "info", sw.ElapsedMilliseconds);

            var innerTargets = new List<string>();
            try
            {
                foreach (var f in Directory.EnumerateFiles(tempDir, "*", SearchOption.AllDirectories))
                {
                    ct.ThrowIfCancellationRequested();
                    // 包内文件按扩展名筛选目标类型；包内未知扩展名不逐个读盘，避免解出几万个资源文件拖垮扫描
                    if (IsTargetExtension(f))
                    {
                        innerTargets.Add(f);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                // 枚举异常按已枚举到的继续
            }

            Interlocked.Add(ref _totalFiles, innerTargets.Count);

            foreach (var inner in innerTargets)
            {
                ct.ThrowIfCancellationRequested();
                var rel = Path.GetRelativePath(tempDir, inner).Replace('\\', '/');
                var child = new WorkItem
                {
                    Path = inner,
                    Depth = item.Depth + 1,
                    ContainerChain = $"{display} › {rel}",
                    ContainerPath = item.Path
                };
                await ScanOneAsync(child, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            ArchiveScanner.SafeDelete(tempDir);
        }
    }

    // ================= 工具 =================

    private ScanFinding MakeFinding(WorkItem item, string name, string display, long size, string verdict, double score, string note, List<string> tags)
    {
        return new ScanFinding
        {
            Path = item.Path,
            DisplayPath = display,
            ContainerPath = item.ContainerPath,
            FileName = name,
            SizeBytes = size,
            Verdict = verdict,
            Score = score,
            Threshold = _req.Threshold,
            Note = note,
            Tags = tags,
            ModelName = _model.Name
        };
    }

    private static byte[]? TryRead(string path, long maxBytes, out string? error)
    {
        error = null;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 128 * 1024, FileOptions.SequentialScan);
            var len = fs.Length;
            if (len > maxBytes)
            {
                error = "文件超过读取上限";
                return null;
            }

            var buf = new byte[len];
            var read = 0;
            while (read < len)
            {
                var n = fs.Read(buf, read, (int)len - read);
                if (n <= 0)
                {
                    break;
                }

                read += n;
            }

            return read == len ? buf : buf.AsSpan(0, read).ToArray();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            error = ex.Message;
            return null;
        }
    }

    private void EmitFinding(ScanFinding finding)
    {
        try
        {
            _onFinding(finding);
        }
        catch
        {
            // 回调异常不能影响扫描线程
        }
    }

    private void AddHistory(ScanFinding f, string verdict, double score, string sha, long size, long elapsedMs)
    {
        lock (_historyGate)
        {
            try
            {
                HistoryStore.Add(new HistoryEntry
                {
                    FilePath = f.DisplayPath,
                    FileName = f.FileName,
                    Verdict = verdict,
                    Score = score,
                    Sha256 = sha ?? string.Empty,
                    SizeBytes = size,
                    ScannedAt = DateTimeOffset.Now,
                    ElapsedMs = elapsedMs
                });
            }
            catch
            {
                // 历史写盘失败不影响扫描
            }
        }
    }

    private void Log(string kind, string fileName, string scoreText, string detail, string verdict, long elapsedMs)
    {
        try
        {
            _onLog(new InferenceLogEntry
            {
                Time = DateTime.Now,
                Kind = kind,
                FileName = fileName,
                ScoreText = scoreText,
                Detail = detail,
                Verdict = verdict,
                ElapsedMs = elapsedMs
            });
        }
        catch
        {
            // 回调异常不能影响扫描线程
        }
    }

    private void EmitProgress(string? stage, bool force)
    {
        var now = Environment.TickCount64;
        if (!force && now - _lastProgressTick < 120)
        {
            return;
        }

        _lastProgressTick = now;

        var snapshot = new ScanProgress
        {
            Stage = stage ?? "扫描中",
            TotalFiles = Volatile.Read(ref _totalFiles),
            FilesScanned = Volatile.Read(ref _filesScanned),
            Threats = Volatile.Read(ref _threats),
            Suspicious = Volatile.Read(ref _suspicious),
            Skipped = Volatile.Read(ref _skipped),
            Errors = Volatile.Read(ref _errors),
            Archives = Volatile.Read(ref _archives),
            CacheHits = Volatile.Read(ref _cacheHits),
            CurrentFile = Volatile.Read(ref _currentFile),
            Elapsed = _sw.Elapsed
        };

        try
        {
            _onProgress(snapshot);
        }
        catch
        {
            // ignore
        }
    }

    // ================= 范围枚举 =================

    private List<WorkItem> BuildWorkItems(CancellationToken ct)
    {
        var list = new List<WorkItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (_req.Mode == ScanMode.Custom)
        {
            foreach (var p in _req.CustomPaths)
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(p))
                {
                    continue;
                }

                try
                {
                    if (File.Exists(p))
                    {
                        if (seen.Add(p))
                        {
                            list.Add(new WorkItem { Path = p, Force = true });
                        }
                    }
                    else if (Directory.Exists(p))
                    {
                        AddDirectory(p, list, seen, ct);
                    }
                }
                catch
                {
                    // 单个自定义路径无效不影响其它路径
                }
            }

            return list;
        }

        IEnumerable<string> roots = _req.Mode switch
        {
            ScanMode.Smart => GetSmartRoots().Select(r => r.Path),
            ScanMode.FullDisk => GetDrives().Select(d => d.RootDirectory.FullName),
            ScanMode.Partition => _req.Drives,
            _ => []
        };

        foreach (var root in roots)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                if (Directory.Exists(root))
                {
                    AddDirectory(root, list, seen, ct);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                // ignore
            }
        }

        return list;
    }


    /// <summary>批量预筛受信任签名文件：返回剩余待分析项，并把受信任项收集到 trustedItems。</summary>
    private async Task<List<WorkItem>> PrefilterTrustedSignaturesAsync(
        List<WorkItem> items, List<(WorkItem Item, string Signer)> trustedItems, CancellationToken ct)
    {
        var candidates = new List<WorkItem>();
        foreach (var it in items)
        {
            if (it.Depth == 0 && string.IsNullOrEmpty(it.ContainerPath) &&
                PeExtensions.Contains(Path.GetExtension(it.Path)))
            {
                candidates.Add(it);
            }
        }

        if (candidates.Count == 0 || string.IsNullOrWhiteSpace(AppSettings.Current.TrustedPublisherThumbprint))
        {
            return items;
        }

        var trustedPaths = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var pin = AppSettings.Current.TrustedPublisherThumbprint;
        var total = candidates.Count;
        int done = 0;

        _totalFiles = total;
        _filesScanned = 0;
        _currentFile = string.Empty;
        EmitProgress($"批量校验文件签名（0/{total}）…", force: true);

        // WinVerifyTrust / 目录签名查询是 I/O + CPU 混合型；旧版固定 2 路并发在 HDD 和老机器上非常慢。
        // 提到 4~12 路并发（按 CPU 核数），同时配合下面的信任结果缓存，第二次扫描几乎不用重验。
        var signatureParallel = WgCompat.Clamp(Environment.ProcessorCount, 4, 12);
        await Task.Run(() =>
        {
            var options = new ParallelOptions
            {
                MaxDegreeOfParallelism = signatureParallel,
                CancellationToken = ct
            };

            Parallel.ForEach(candidates, options, item =>
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    // 已命中增量扫描缓存的干净文件直接留给分析阶段走缓存，不必再做一次 WinVerifyTrust。
                    var skipSignature = false;
                    long fiLength = 0;
                    long fiTicks = 0;
                    var haveFi = false;
                    if (_req.EnableCache && !item.Force)
                    {
                        try
                        {
                            var fi = new FileInfo(item.Path);
                            if (fi.Exists)
                            {
                                fiLength = fi.Length;
                                fiTicks = fi.LastWriteTimeUtc.Ticks;
                                haveFi = true;
                                if (ScanCache.TryGetClean(item.Path, fiLength, fiTicks,
                                        _model.Id, _req.Threshold, CachePolicy, out _))
                                {
                                    skipSignature = true;
                                }
                                else if (ScanCache.TryGetTrusted(item.Path, fiLength, fiTicks, pin, out var cachedSigner))
                                {
                                    trustedPaths[item.Path] = cachedSigner ?? string.Empty;
                                    skipSignature = true;
                                }
                            }
                        }
                        catch
                        {
                            // 读取属性失败则按正常签名校验
                        }
                    }

                    if (!skipSignature &&
                        AuthenticodeTrust.IsTrustedPublisher(item.Path, pin, out var signer))
                    {
                        trustedPaths[item.Path] = signer ?? string.Empty;
                        if (_req.EnableCache && !item.Force && haveFi)
                        {
                            try
                            {
                                ScanCache.PutTrusted(item.Path, fiLength, fiTicks, pin, signer ?? string.Empty);
                            }
                            catch
                            {
                                // 信任缓存写入失败不影响扫描
                            }
                        }
                    }
                }
                catch
                {
                    // 单个文件签名校验异常不阻断批处理
                }

                var n = Interlocked.Increment(ref done);
                _filesScanned = n;
                _currentFile = item.Path;
                EmitProgress($"批量校验文件签名（{n}/{total}）…", false);
            });
        }, ct).ConfigureAwait(false);

        if (trustedPaths.IsEmpty)
        {
            return items;
        }

        var remaining = new List<WorkItem>(items.Count - trustedPaths.Count);
        foreach (var item in items)
        {
            if (trustedPaths.TryGetValue(item.Path, out var signer))
            {
                trustedItems.Add((item, signer));
            }
            else
            {
                remaining.Add(item);
            }
        }

        return remaining;
    }

    private static void AddDirectory(string root, List<WorkItem> list, HashSet<string> seen, CancellationToken ct)
    {
        var stack = new Stack<string>();
        stack.Push(root);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var dir = stack.Pop();

            try
            {
                // 单次 FileSystemInfo 枚举同时拿到类型/属性/名字，避免 HDD 上对每个目录做 3 次以上元数据往返。
                var dirInfo = new DirectoryInfo(dir);
                foreach (var entry in dirInfo.EnumerateFileSystemInfos())
                {
                    ct.ThrowIfCancellationRequested();

                    try
                    {
                        var attrs = entry.Attributes;
                        if ((attrs & FileAttributes.ReparsePoint) != 0)
                        {
                            continue;
                        }

                        if (entry is DirectoryInfo)
                        {
                            if (SkipDirNames.Contains(entry.Name))
                            {
                                continue;
                            }

                            stack.Push(entry.FullName);
                        }
                        else if (IsTargetExtension(entry.Name))
                        {
                            var path = entry.FullName;
                            if (seen.Add(path))
                            {
                                list.Add(new WorkItem { Path = path });
                            }
                        }
                    }
                    catch
                    {
                        // 单个条目属性读取失败跳过，不影响整个目录
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (UnauthorizedAccessException)
            {
                // 无权限目录跳过
            }
            catch (IOException)
            {
                // 设备/网络路径异常跳过
            }
        }
    }
}