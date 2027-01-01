using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WindGird.UI.Services.Security;

/// <summary>
/// 用户文件事务看门狗（纯用户态，不依赖内核驱动）。
/// 启动时镜像受保护目录到回滚保险库；监听 Changed/Renamed/Deleted 事件。
/// 1 秒内修改超过 100 个唯一文件进入可疑事务：逐个比对修改前后的熵、文件头和扩展名，
/// 只有“批量修改 + 加密特征”同时成立才判定为疑似勒索，询问用户是否回滚。
/// 备份目录带本次开机标识，下次开机启动时自动清理上一轮未删除的备份。
/// </summary>
public sealed class FileTransactionGuard : IDisposable
{
    private sealed class Incident
    {
        public DateTime StartedUtc { get; } = DateTime.UtcNow;
        public HashSet<string> Files { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int EncryptedLike;
        public int Checked;
    }

    private sealed class PendingBaseline
    {
        public required string Path;
        public DateTime DueUtc;
        public bool Frozen;
    }

    private sealed class SessionInfo
    {
        public DateTime BootMarkerUtc { get; set; }
        public DateTime StartedUtc { get; set; }
        public string Root { get; set; } = "";
    }

    private const int BurstThreshold = 100;
    private const int DeletionBurstThreshold = 100;
    private const int WindowMs = 1000;
    private const int DebounceMs = 2000;
    private const long MaxBaselineFileBytes = 64L * 1024 * 1024;
    private const long DefaultMaxVaultBytes = 1024L * 1024 * 1024;
    private const long MinVaultBytes = 64L * 1024 * 1024;
    private const long MaxVaultBytesLimit = 4L * 1024 * 1024 * 1024;
    private const int MaxBaselineFiles = 20000;
    private const double HighEntropy = 7.20;
    private const int SampleBytes = 64 * 1024;

    private readonly string _vaultRoot;
    private readonly string[] _roots;
    private readonly long _maxVaultBytes;
    private readonly object _gate = new();
    private readonly object _vaultGate = new();
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Dictionary<string, DateTime> _recentTouch = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _recentDelete = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _selfWrites = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, PendingBaseline> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _frozen = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private string _sessionDir = "";
    private bool _running;
    private bool _prompting;
    private bool _restoringDeletes;
    private DateTime _lastIncidentUtc = DateTime.MinValue;
    private DateTime _lastDeletionBurstUtc = DateTime.MinValue;

    public FileTransactionGuard(string vaultRoot, IEnumerable<string> protectedRoots, long maxVaultBytes = DefaultMaxVaultBytes)
    {
        _vaultRoot = vaultRoot;
        _roots = protectedRoots.Where(Directory.Exists)
            .Select(Path.GetFullPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        _maxVaultBytes = Math.Clamp(maxVaultBytes, MinVaultBytes, MaxVaultBytesLimit);
    }

    public bool IsRunning => _running;
    public int BaselineFiles { get; private set; }
    public long BaselineBytes { get; private set; }
    public int RollbackCount { get; private set; }
    public int DismissedCount { get; private set; }
    public int BlockedDeleteCount { get; private set; }
    public string LastEventText { get; private set; } = "等待文件写入";

    /// <summary>返回 true=立即回滚；false=不回滚，保留备份到下次开机前。</summary>
    public Func<IncidentSummary, Task<bool>>? ConfirmRollbackAsync { get; set; }
    public Action<string>? Log { get; set; }

    public sealed record IncidentSummary(int ChangedFiles, int EncryptedLike, string SamplePaths, string Reason);
    public sealed record DeletionSummary(int DeletedFiles, int RestoredFiles, string SamplePaths);

    /// <summary>批量删除被拦截并从基线恢复后触发（UI 可弹提示）。</summary>
    public Action<DeletionSummary>? DeletionBlocked;

    public void Start()
    {
        if (_running) return;
        if (_roots.Length == 0) return;

        _cts = new CancellationTokenSource();
        var bootMarker = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        // 同一开机周期内只保留一个会话目录并复用：旧版每次启动程序都会新建一份完整基线，
        // 反复启动会把 RollbackVault 叠到几十 GB。这里先清理上一轮开机和同一开机的重复会话。
        _sessionDir = PrepareSessionForBoot(bootMarker);
        Directory.CreateDirectory(Path.Combine(_sessionDir, "baseline"));
        var sessionMeta = Path.Combine(_sessionDir, "session.json");
        if (!File.Exists(sessionMeta))
        {
            try
            {
                File.WriteAllText(sessionMeta, JsonSerializer.Serialize(new SessionInfo
                {
                    BootMarkerUtc = bootMarker,
                    StartedUtc = DateTime.UtcNow,
                    Root = string.Join(";", _roots),
                }));
            }
            catch { }
        }
        RefreshBaselineStats();

        _running = true;
        foreach (var root in _roots)
        {
            try
            {
                var w = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024,
                    EnableRaisingEvents = true,
                };
                w.Changed += (_, e) => OnFileEvent(e.FullPath, "changed");
                w.Created += (_, e) => OnFileEvent(e.FullPath, "created");
                w.Deleted += (_, e) => OnFileEvent(e.FullPath, "deleted");
                w.Renamed += (_, e) =>
                {
                    OnFileEvent(e.OldFullPath, "renamed-from");
                    OnFileEvent(e.FullPath, "renamed-to");
                };
                w.Error += (_, _) => OnFileEvent(root, "watcher-overflow");
                _watchers.Add(w);
            }
            catch (Exception ex) { Log?.Invoke("txguard watcher: " + ex.Message); }
        }

        _loop = Task.Run(() => RunLoopAsync(_cts.Token));
        _ = Task.Run(() => SeedBaselineAsync(_cts.Token));
    }

    public void Stop()
    {
        if (!_running) return;
        _running = false;
        try { _cts?.Cancel(); } catch { }
        foreach (var w in _watchers) { try { w.Dispose(); } catch { } }
        _watchers.Clear();
    }

    public void Dispose() => Stop();

    private string PrepareSessionForBoot(DateTime bootMarkerUtc)
    {
        var sameBoot = new List<(string Dir, DateTime StartedUtc)>();
        try
        {
            if (Directory.Exists(_vaultRoot))
            {
                foreach (var dir in Directory.GetDirectories(_vaultRoot, "session-*"))
                {
                    var same = false;
                    var started = DateTime.MinValue;
                    try
                    {
                        var meta = Path.Combine(dir, "session.json");
                        if (File.Exists(meta))
                        {
                            var info = JsonSerializer.Deserialize<SessionInfo>(File.ReadAllText(meta));
                            same = info != null && Math.Abs((info.BootMarkerUtc - bootMarkerUtc).TotalSeconds) < 120;
                            if (info != null) started = info.StartedUtc;
                        }
                    }
                    catch { }

                    if (same && Directory.Exists(Path.Combine(dir, "baseline")))
                        sameBoot.Add((dir, started));
                    else
                    {
                        TryDeleteSession(dir);
                        Log?.Invoke($"txguard cleanup: removed stale session {Path.GetFileName(dir)}");
                    }
                }
            }
        }
        catch (Exception ex) { Log?.Invoke("txguard cleanup: " + ex.Message); }

        string? adopt = null;
        if (sameBoot.Count > 0)
        {
            sameBoot.Sort((a, b) => b.StartedUtc.CompareTo(a.StartedUtc));
            adopt = sameBoot[0].Dir;
            for (var i = 1; i < sameBoot.Count; i++)
            {
                TryDeleteSession(sameBoot[i].Dir);
                Log?.Invoke($"txguard cleanup: removed duplicate same-boot session {Path.GetFileName(sameBoot[i].Dir)}");
            }
        }

        if (adopt != null)
        {
            Log?.Invoke($"txguard session: reuse {Path.GetFileName(adopt)}");
            return adopt;
        }

        var fresh = Path.Combine(_vaultRoot, "session-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fff"));
        Directory.CreateDirectory(Path.Combine(fresh, "baseline"));
        return fresh;
    }

    private void TryDeleteSession(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
        catch (Exception ex) { Log?.Invoke($"txguard cleanup failed: {Path.GetFileName(dir)}: {ex.Message}"); }
    }

    private void RefreshBaselineStats()
    {
        var bytes = 0L;
        var count = 0;
        try
        {
            foreach (var file in EnumerateFilesSafe(Path.Combine(_sessionDir, "baseline")))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if (!fi.Exists || fi.Length <= 0) continue;
                    bytes += fi.Length;
                    count++;
                }
                catch { }
            }
        }
        catch { }
        lock (_vaultGate)
        {
            BaselineBytes = bytes;
            BaselineFiles = count;
        }
    }

    private bool TryCopyBaseline(string sourcePath, string baselinePath)
    {
        try
        {
            var fi = new FileInfo(sourcePath);
            if (!fi.Exists || fi.Length == 0 || fi.Length > MaxBaselineFileBytes) return false;
            lock (_vaultGate)
            {
                var oldLen = 0L;
                if (File.Exists(baselinePath))
                {
                    try { oldLen = new FileInfo(baselinePath).Length; } catch { oldLen = 0; }
                }
                if (oldLen == 0 && BaselineFiles >= MaxBaselineFiles) return false;
                var newTotal = BaselineBytes - oldLen + fi.Length;
                if (newTotal > _maxVaultBytes) return false;
                var parent = Path.GetDirectoryName(baselinePath);
                if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                File.Copy(sourcePath, baselinePath, true);
                BaselineBytes = Math.Max(0, newTotal);
                if (oldLen == 0) BaselineFiles++;
                return true;
            }
        }
        catch { return false; }
    }

    private void DeleteBaseline(string baselinePath)
    {
        try
        {
            lock (_vaultGate)
            {
                if (!File.Exists(baselinePath)) return;
                var len = 0L;
                try { len = new FileInfo(baselinePath).Length; } catch { }
                File.Delete(baselinePath);
                BaselineBytes = Math.Max(0, BaselineBytes - len);
                if (len > 0) BaselineFiles = Math.Max(0, BaselineFiles - 1);
            }
        }
        catch { }
    }

    private void SeedBaselineAsync(CancellationToken ct)
    {
        foreach (var root in _roots)
        {
            if (ct.IsCancellationRequested || BaselineFiles >= MaxBaselineFiles || BaselineBytes >= _maxVaultBytes) break;
            try
            {
                foreach (var file in EnumerateFilesSafe(root))
                {
                    if (ct.IsCancellationRequested || BaselineFiles >= MaxBaselineFiles || BaselineBytes >= _maxVaultBytes) break;
                    try
                    {
                        var rel = RootRelative(root, file);
                        if (rel == null) continue;
                        var dst = BaselinePath(root, rel);
                        // 同一开机复用的会话已有基线，不重写也不重复占用空间。
                        if (File.Exists(dst)) continue;
                        TryCopyBaseline(file, dst);
                    }
                    catch { }
                }
            }
            catch { }
        }
        Log?.Invoke($"txguard baseline: {BaselineFiles} files, {BaselineBytes / (1024 * 1024)} MB (session {Path.GetFileName(_sessionDir)})");
    }

    private static IEnumerable<string> EnumerateFilesSafe(string root)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var dir = stack.Pop();
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(dir); } catch { continue; }
            foreach (var f in files) yield return f;
            IEnumerable<string> subs;
            try { subs = Directory.EnumerateDirectories(dir); } catch { continue; }
            foreach (var s in subs)
            {
                try
                {
                    var attr = File.GetAttributes(s);
                    if ((attr & FileAttributes.ReparsePoint) != 0) continue;
                    if ((attr & FileAttributes.System) != 0) continue;
                    var name = Path.GetFileName(s);
                    if (name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) || name.Equals(".git", StringComparison.OrdinalIgnoreCase)) continue;
                }
                catch { continue; }
                stack.Push(s);
            }
        }
    }

    private string? FindRoot(string fullPath)
    {
        foreach (var root in _roots)
        {
            var r = root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (fullPath.StartsWith(r, StringComparison.OrdinalIgnoreCase)) return root;
        }
        return null;
    }

    private static string? RootRelative(string root, string fullPath)
    {
        var r = root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!fullPath.StartsWith(r, StringComparison.OrdinalIgnoreCase)) return null;
        return fullPath[r.Length..];
    }

    private string BaselinePath(string root, string rel)
    {
        var idx = Array.FindIndex(_roots, x => string.Equals(x, root, StringComparison.OrdinalIgnoreCase));
        if (idx < 0) idx = 0;
        return Path.Combine(_sessionDir, "baseline", idx.ToString(), rel);
    }

    private string? BaselineFor(string fullPath)
    {
        var root = FindRoot(fullPath);
        if (root == null) return null;
        var rel = RootRelative(root, fullPath);
        if (rel == null) return null;
        var p = BaselinePath(root, rel);
        return File.Exists(p) ? p : null;
    }

    private void OnFileEvent(string path, string kind)
    {
        try
        {
            if (string.IsNullOrEmpty(path)) return;
            path = Path.GetFullPath(path);
            // Ignore watcher echoes produced by our own baseline restore.
            lock (_gate)
            {
                if (_selfWrites.TryGetValue(path, out var until))
                {
                    if (DateTime.UtcNow < until) return;
                    _selfWrites.Remove(path);
                }
            }
            if (!File.Exists(path) && !Directory.Exists(path) && kind != "renamed-from" && kind != "deleted") return;
            if (kind == "watcher-overflow")
            {
                Log?.Invoke("txguard: watcher buffer overflow");
                return;
            }
            if (File.Exists(path) == false && kind != "deleted" && kind != "renamed-from") return;

            lock (_gate)
            {
                // Frozen entries hold the pre-incident original in the vault; never advance their baseline
                // while the ransomware decision is pending or after the user chose to keep backups until reboot.
                if (!_frozen.Contains(path))
                {
                    var now = DateTime.UtcNow;
                    if (!_pending.ContainsKey(path))
                        _pending[path] = new PendingBaseline { Path = path, DueUtc = now.AddMilliseconds(DebounceMs) };
                    else
                    {
                        _pending[path].DueUtc = now.AddMilliseconds(DebounceMs);
                        _pending[path].Frozen = false;
                    }
                }
            }

            // Only real content-changing events count toward the 1s burst window.
            if (kind == "changed" || kind == "created" || kind == "renamed-to" || kind == "deleted" || kind == "renamed-from")
            {
                lock (_gate)
                {
                    _recentTouch[path] = DateTime.UtcNow;
                    if (kind == "deleted") _recentDelete[path] = DateTime.UtcNow;
                }
            }
        }
        catch { }
    }

    private async Task RunLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(150, ct).ConfigureAwait(false);
                await TickAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { Log?.Invoke("txguard loop: " + ex.Message); }
        }
    }

    private async Task TickAsync(CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var windowStart = now.AddMilliseconds(-WindowMs);
        int burstCount;
        List<string> burstPaths;
        List<string> deletedPaths;
        lock (_gate)
        {
            foreach (var key in _recentTouch.Where(kv => kv.Value < windowStart).Select(kv => kv.Key).ToList())
                _recentTouch.Remove(key);
            foreach (var key in _recentDelete.Where(kv => kv.Value < windowStart).Select(kv => kv.Key).ToList())
                _recentDelete.Remove(key);
            foreach (var key in _selfWrites.Where(kv => kv.Value < now).Select(kv => kv.Key).ToList())
                _selfWrites.Remove(key);
            burstPaths = _recentTouch.Keys
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            burstCount = burstPaths.Count;
            deletedPaths = _recentDelete.Keys
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        // Mass-deletion shield: 1s 内删除达到阈值时立即从基线自愈，不等 2s 防抖清理。
        if (deletedPaths.Count >= DeletionBurstThreshold && !_restoringDeletes &&
            (now - _lastDeletionBurstUtc).TotalSeconds > 2)
        {
            await HandleDeletionBurstAsync(deletedPaths, ct).ConfigureAwait(false);
            return; // snapshot may be stale after restoring; re-evaluate on next tick
        }

        if (burstCount >= BurstThreshold && !_prompting && (now - _lastIncidentUtc).TotalSeconds > 5)
        {
            lock (_gate) { _recentTouch.Clear(); }
            await HandleBurstAsync(burstPaths, ct).ConfigureAwait(false);
            return;
        }

        // Normal (non-burst) changes: after debounce, refresh baseline to the latest content.
        List<string> due;
        lock (_gate)
        {
            due = _pending.Values.Where(p => !p.Frozen && p.DueUtc <= now).Select(p => p.Path).ToList();
            foreach (var p in due) _pending.Remove(p);
        }
        foreach (var path in due)
        {
            if (ct.IsCancellationRequested) break;
            try
            {
                var root = FindRoot(path);
                if (root == null) continue;
                var rel = RootRelative(root, path);
                if (rel == null) continue;
                var baseline = BaselinePath(root, rel);
                if (File.Exists(path))
                {
                    if (new FileInfo(path).Length > MaxBaselineFileBytes) continue;
                    TryCopyBaseline(path, baseline);
                }
                else
                {
                    // Deleted file: keep its baseline in the vault until this boot ends.
                    // This makes burst deletions recoverable and lets users restore accidental deletes;
                    // the next boot cleanup removes the whole session.
                }
            }
            catch { }
        }
    }

    private async Task HandleDeletionBurstAsync(List<string> deletedPaths, CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return;
        _restoringDeletes = true;
        try
        {
            var restored = 0;
            var seen = 0;
            var restoredPaths = new List<string>();
            foreach (var path in deletedPaths)
            {
                if (ct.IsCancellationRequested) break;
                var baseline = BaselineFor(path);
                if (baseline == null) continue;
                seen++;
                try
                {
                    var parent = Path.GetDirectoryName(path);
                    if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                    lock (_gate) { _selfWrites[path] = DateTime.UtcNow.AddSeconds(4); }
                    File.Copy(baseline, path, true);
                    restored++;
                    restoredPaths.Add(path);
                }
                catch { }
            }

            BlockedDeleteCount += restored;
            lock (_gate)
            {
                var suppressUntil = DateTime.UtcNow.AddSeconds(4);
                foreach (var p in deletedPaths)
                {
                    _recentDelete.Remove(p);
                    _recentTouch.Remove(p);
                    _pending.Remove(p);
                    // Also suppress late deletion watcher events queued for the same burst.
                    _selfWrites[p] = suppressUntil;
                }
            }
            LastEventText = restored > 0
                ? $"已阻止批量删除：恢复 {restored}/{deletedPaths.Count} 个文件"
                : $"检测到批量删除 {deletedPaths.Count} 个文件，但无可恢复基线";
            Log?.Invoke($"txguard deletion-burst: {deletedPaths.Count} deleted, {seen} with baseline, restored {restored} => BLOCKED");
            try { DeletionBlocked?.Invoke(new DeletionSummary(deletedPaths.Count, restored, string.Join("; ", deletedPaths.Take(5)))); }
            catch { }
            await Task.CompletedTask.ConfigureAwait(false);
        }
        finally
        {
            _lastDeletionBurstUtc = DateTime.UtcNow;
            _restoringDeletes = false;
        }
    }

    private static double Entropy(byte[] data)
    {
        if (data.Length == 0) return 0;
        var counts = new int[256];
        foreach (var b in data) counts[b]++;
        double e = 0;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            var p = (double)c / data.Length;
            e -= p * Math.Log2(p);
        }
        return e;
    }

    private static byte[] ReadSample(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var len = (int)Math.Min(fs.Length, SampleBytes);
            var buf = new byte[len];
            var read = 0;
            while (read < len)
            {
                var n = fs.Read(buf, read, len - read);
                if (n <= 0) break;
                read += n;
            }
            return read == len ? buf : buf.AsSpan(0, read).ToArray();
        }
        catch { return Array.Empty<byte>(); }
    }

    private static bool LooksEncrypted(string path, string? baselinePath)
    {
        var cur = ReadSample(path);
        if (cur.Length < 256) return false;
        var curE = Entropy(cur);
        if (curE < HighEntropy) return false;
        if (baselinePath == null || !File.Exists(baselinePath)) return cur.Length >= 4096; // new file full random looks encrypted
        var old = ReadSample(baselinePath);
        if (old.Length < 64) return false;
        var oldE = Entropy(old);
        if (oldE >= HighEntropy) return false; // already compressed/encrypted source
        var headerChanged = old.Length >= 16 && cur.Length >= 16 && !old.AsSpan(0, 16).SequenceEqual(cur.AsSpan(0, 16));
        var extChange = !string.Equals(Path.GetExtension(path), Path.GetExtension(baselinePath), StringComparison.OrdinalIgnoreCase);
        return headerChanged || extChange || curE >= 7.70;
    }

    private async Task HandleBurstAsync(List<string> files, CancellationToken ct)
    {
        _prompting = true;
        try
        {
            var encrypted = new List<string>();
            var checkedFiles = 0;
            foreach (var f in files.Take(400))
            {
                if (ct.IsCancellationRequested) break;
                if (!File.Exists(f)) continue;
                checkedFiles++;
                var baseline = BaselineFor(f);
                if (LooksEncrypted(f, baseline)) encrypted.Add(f);
            }
            var encryptedLike = encrypted.Count;
            var ratio = checkedFiles == 0 ? 0 : (double)encryptedLike / checkedFiles;
            var ransomware = encryptedLike >= 5 && ratio >= 0.5;
            LastEventText = $"短时间内修改 {files.Count} 个文件，高熵/改扩展名 {encryptedLike}/{checkedFiles}";
            Log?.Invoke("txguard burst: " + LastEventText + (ransomware ? " => RANSOMWARE" : " => bulk-normal"));

            if (!ransomware)
            {
                // Normal bulk update: let baselines follow the new content.
                lock (_gate) { foreach (var f in files) _pending.Remove(f); }
                foreach (var f in files)
                {
                    var root = FindRoot(f);
                    if (root == null) continue;
                    var rel = RootRelative(root, f);
                    if (rel == null) continue;
                    var baseline = BaselinePath(root, rel);
                    if (File.Exists(f)) TryCopyBaseline(f, baseline);
                    else DeleteBaseline(baseline);
                }
                return;
            }

            // Freeze baselines for the touched files; they remain the pre-modification originals.
            lock (_gate)
            {
                foreach (var f in files) { _frozen.Add(f); _pending[f] = new PendingBaseline { Path = f, DueUtc = DateTime.MaxValue, Frozen = true }; }
            }
            var summary = new IncidentSummary(files.Count, encryptedLike, string.Join("; ", files.Take(5)),
                $"1 秒内修改 {files.Count} 个文件，其中 {encryptedLike}/{checkedFiles} 个呈高熵加密特征");
            var confirm = ConfirmRollbackAsync;
            var rollback = confirm != null && await confirm(summary).ConfigureAwait(false);
            if (rollback)
            {
                var restored = 0;
                foreach (var f in files)
                {
                    var baseline = BaselineFor(f);
                    if (baseline == null) continue;
                    try
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(f)!);
                        File.Copy(baseline, f, true);
                        restored++;
                    }
                    catch { }
                }
                RollbackCount += restored;
                LastEventText = $"已回滚 {restored} 个文件";
                Log?.Invoke($"txguard rollback: restored {restored} files");
                lock (_gate) { foreach (var f in files) _pending.Remove(f); _frozen.Clear(); }
            }
            else
            {
                DismissedCount++;
                // Keep backups in this boot's session dir; they are deleted on next boot by CleanupPreviousBootSessions.
                LastEventText = $"已保留备份到下次重启前（{files.Count} 个文件）";
                Log?.Invoke($"txguard rollback declined; backups kept until next boot ({files.Count} files)");
                // Keep _frozen so the preserved originals cannot be overwritten by later normal-change baselining.
            }
        }
        finally
        {
            _lastIncidentUtc = DateTime.UtcNow;
            _prompting = false;
        }
    }
}
