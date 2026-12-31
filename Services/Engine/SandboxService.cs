using System.Collections;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace WindGird.UI.Services.Engine;

/// <summary>沙箱复核结果。</summary>
public sealed class SandboxResult
{
    /// <summary>malicious / suspicious / clean</summary>
    public string Verdict { get; set; } = "clean";

    /// <summary>行为评分（0 ~ 100）。</summary>
    public int Score { get; set; }

    /// <summary>dynamic（真实运行观察）/ static（静态字符串复核）。</summary>
    public string Method { get; set; } = "static";

    public bool Executed { get; set; }
    public bool Blocked { get; set; }
    public string Summary { get; set; } = string.Empty;
    public List<string> Reasons { get; set; } = [];
    public List<string> BlockReasons { get; set; } = [];
    public long ElapsedMs { get; set; }

    public bool IsMalicious => Verdict == "malicious";
    public bool IsSuspicious => Verdict == "suspicious";
}

/// <summary>沙箱运行期间的实时行为事件，用于在界面上实时展示进程命令、文件、注册表与网络活动。</summary>
public sealed class SandboxEvent
{
    public long OffsetMs { get; set; }
    /// <summary>status / process / file / registry / network</summary>
    public string Category { get; set; } = "status";
    public string Title { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
    /// <summary>info / ok / warn / danger</summary>
    public string Severity { get; set; } = "info";
}

/// <summary>
/// 轻量行为沙箱：给模型没认出来、但被熵值 / 高危 API 字符串 / 叠加数据引擎标成可疑的样本做二次复核。
///
/// 真实运行（仅 PE 可执行文件）：
///   · 样本复制到独立沙箱目录，目录设为低完整性（Low IL），用低完整性主令牌启动，写不了用户目录和注册表自启动；
///   · 进程加入 Job Object：随沙箱关闭强制终止、最多 12 个进程、512MB 内存；窗口、桌面和剪贴板按正常程序处理，不屏蔽 UI；
///   · 观察窗口内轮询：子进程树、对外 TCP 连接、启动项目录、Run/RunOnce 注册表键、沙箱目录内释放的文件、自删除；
///   · 窗口结束强制终止整个进程树并清理目录，按行为评分给出 恶意 / 可疑 / 干净。
/// 非 PE（图片 / PDF / Office 宏 / 未知文件）只做静态复核：高危 API 字符串、宏自动执行特征、熵值。
/// </summary>
public static class SandboxService
{
    public static bool IsSupported => OperatingSystem.IsWindows();

    // ================= 对外入口 =================

    /// <summary>对磁盘上的文件做沙箱复核：PE 可执行文件真实运行，其余类型静态复核。</summary>
    public static SandboxResult RunOnDiskFile(string path, string fileName, int timeoutMs, CancellationToken ct, Action<SandboxEvent>? onEvent = null)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists)
            {
                return Fail("原文件已不存在，无法送入沙箱", sw);
            }

            // 只取前 64MB；更大的样本直接静态复核（不再整文件读入内存）
            if (fi.Length > 64L * 1024 * 1024)
            {
                var large = AnalyzeStatic(path, fileName);
                large.Reasons.Insert(0, "样本超过 64MB，仅对前 64MB 做静态复核，未在沙箱中运行");
                large.Summary = "静态复核（大文件）：" + (large.Reasons.Count > 0 ? string.Join("；", large.Reasons.Take(5)) : "未发现高危特征");
                large.ElapsedMs = sw.ElapsedMilliseconds;
                return large;
            }

            var data = File.ReadAllBytes(path);
            var result = RunBytes(data, fileName, timeoutMs, ct, preferDiskSource: path, onEvent: onEvent);
            result.ElapsedMs = sw.ElapsedMilliseconds;
            return result;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Fail("读取样本失败：" + ex.Message, sw);
        }
    }

    /// <summary>对内存里的样本字节做沙箱复核。preferDiskSource 用于告诉沙箱优先从哪里复制（避免重复写盘）。</summary>
    public static SandboxResult RunBytes(byte[] data, string fileName, int timeoutMs, CancellationToken ct, string? preferDiskSource = null, Action<SandboxEvent>? onEvent = null)
    {
        var sw = Stopwatch.StartNew();
        if (data.Length == 0)
        {
            return Fail("样本为空", sw);
        }

        if (!IsRunnablePe(data, out var notRunnableReason))
        {
            var st = AnalyzeStatic(data, fileName);
            if (!string.IsNullOrEmpty(notRunnableReason))
            {
                st.Reasons.Insert(0, notRunnableReason);
            }

            st.Method = "static";
            st.ElapsedMs = sw.ElapsedMilliseconds;
            return st;
        }

        if (!IsSupported)
        {
            var st = AnalyzeStatic(data, fileName);
            st.Method = "static";
            st.ElapsedMs = sw.ElapsedMilliseconds;
            return st;
        }

        try
        {
            var dynamic = RunDynamic(data, fileName, timeoutMs, ct, preferDiskSource, sw, onEvent);
            return dynamic;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // 沙箱启动失败时退回静态复核，至少给出高危字符串结论
            var st = AnalyzeStatic(data, fileName);
            st.Method = "static";
            st.Reasons.Insert(0, "沙箱启动失败，改做静态复核：" + ex.Message);
            st.Summary = (st.Reasons.Count > 0 ? string.Join("；", st.Reasons) : "静态复核未发现异常行为");
            st.ElapsedMs = sw.ElapsedMilliseconds;
            return st;
        }
    }

    /// <summary>只做静态复核（非 PE / 沙箱不可用时的兜底）。</summary>
    public static SandboxResult AnalyzeStatic(byte[] data, string fileName)
    {
        var reasons = new List<string>();
        var score = 0;

        var api = ApiStringAnalyzer.Analyze(data);
        if (api.Score > 0)
        {
            score += api.Score;
            if (api.Combos.Count > 0)
            {
                reasons.Add("高危 API 组合：" + string.Join(" / ", api.Combos));
            }

            if (api.Matched.Count > 0)
            {
                reasons.Add("高危 API / 特征字符串：" + string.Join("、", api.Matched.Take(8)) +
                            (api.Matched.Count > 8 ? $" 等 {api.Matched.Count} 项" : string.Empty));
            }
        }

        if (data.Length >= 1024 && data.Length <= 64 * 1024 * 1024)
        {
            var entropy = EntropyAnalyzer.Analyze(data);
            if (entropy.LooksPacked)
            {
                score += 3;
                reasons.Add($"高熵载荷（整体熵 {entropy.Overall:0.00}，疑似加密/加壳）");
            }
        }

        var verdict = score >= 30 ? "malicious" : score >= 8 ? "suspicious" : "clean";
        var summary = reasons.Count > 0
            ? "静态复核：" + string.Join("；", reasons)
            : "静态复核未发现高危 API 或自动执行特征";

        return new SandboxResult
        {
            Verdict = verdict,
            Score = Math.Min(100, score),
            Method = "static",
            Executed = false,
            Reasons = reasons,
            Summary = summary
        };
    }

    private static SandboxResult AnalyzeStatic(string path, string fileName)
    {
        const long cap = 64L * 1024 * 1024;
        var fi = new FileInfo(path);
        byte[] data;
        if (fi.Length <= cap)
        {
            data = File.ReadAllBytes(path);
        }
        else
        {
            data = new byte[cap];
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var offset = 0;
            while (offset < data.Length)
            {
                var read = fs.Read(data, offset, data.Length - offset);
                if (read <= 0) break;
                offset += read;
            }

            if (offset < data.Length)
            {
                Array.Resize(ref data, offset);
            }
        }

        return AnalyzeStatic(data, fileName);
    }

    private static SandboxResult Fail(string why, Stopwatch sw) => new()
    {
        Verdict = "clean",
        Score = 0,
        Method = "static",
        Executed = false,
        Summary = "沙箱未执行：" + why,
        Reasons = [why],
        ElapsedMs = sw.ElapsedMilliseconds
    };

    // ================= PE 可执行性判断 =================

    private static bool IsRunnablePe(byte[] data, out string notRunnableReason)
    {
        notRunnableReason = string.Empty;
        if (!IsPeImage(data, out var machine, out var characteristics, out var subsystem))
        {
            notRunnableReason = "非 PE 文件，仅做静态复核";
            return false;
        }

        if ((characteristics & 0x2000) != 0)
        {
            notRunnableReason = "DLL 动态库无法直接运行，仅做静态复核";
            return false;
        }

        if (subsystem == 1)
        {
            notRunnableReason = "原生/驱动子系统文件不直接运行，仅做静态复核";
            return false;
        }

        if (machine != 0x014C && machine != 0x8664)
        {
            notRunnableReason = "非 x86/x64 架构，仅做静态复核";
            return false;
        }

        return true;
    }

    internal static bool IsPeImage(byte[] data, out ushort machine, out ushort characteristics, out ushort subsystem)
    {
        machine = 0;
        characteristics = 0;
        subsystem = 0;
        if (data.Length < 0x100)
        {
            return false;
        }

        if (data[0] != (byte)'M' || data[1] != (byte)'Z')
        {
            return false;
        }

        var peOff = BitConverter.ToInt32(data, 0x3C);
        if (peOff < 0x40 || peOff + 0x60 > data.Length)
        {
            return false;
        }

        if (data[peOff] != (byte)'P' || data[peOff + 1] != (byte)'E' || data[peOff + 2] != 0 || data[peOff + 3] != 0)
        {
            return false;
        }

        machine = BitConverter.ToUInt16(data, peOff + 4);
        characteristics = BitConverter.ToUInt16(data, peOff + 22);
        var optMagic = BitConverter.ToUInt16(data, peOff + 24);
        if (optMagic != 0x10B && optMagic != 0x20B)
        {
            return false;
        }

        subsystem = BitConverter.ToUInt16(data, peOff + 24 + 68);
        return true;
    }

    // ================= 动态沙箱 =================

    private static SandboxResult RunDynamic(byte[] data, string fileName, int timeoutMs, CancellationToken ct,
        string? preferDiskSource, Stopwatch sw, Action<SandboxEvent>? onEvent = null)
    {
        // timeoutMs <= 0 表示无时间限制：一直运行到样本自己退出或用户取消。
        var unlimited = timeoutMs <= 0;
        if (!unlimited)
        {
            timeoutMs = Math.Clamp(timeoutMs, 1500, 60000);
        }

        var sandboxRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WindGird", "Sandbox");
        var runDir = Path.Combine(sandboxRoot, "run-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(runDir);

        var sampleName = SafeSampleName(fileName);
        var samplePath = Path.Combine(runDir, sampleName);

        IntPtr job = IntPtr.Zero;
        IntPtr hProcess = IntPtr.Zero;
        IntPtr hThread = IntPtr.Zero;
        var reasons = new List<string>();
        var blockReasons = new List<string>();
        var score = 0;
        var executed = false;
        var blockRequested = false;
        string blockTitle = string.Empty;
        string blockDetail = string.Empty;

        void Emit(string category, string title, string detail, string severity = "info")
        {
            if (onEvent is null) return;
            try
            {
                onEvent(new SandboxEvent
                {
                    OffsetMs = sw.ElapsedMilliseconds,
                    Category = category,
                    Title = title,
                    Detail = detail,
                    Severity = severity
                });
            }
            catch
            {
                // 界面回调异常不影响沙箱本身运行
            }
        }

        void TriggerBlock(string title, string detail, string reason)
        {
            if (blockRequested) return;
            blockRequested = true;
            blockTitle = title;
            blockDetail = detail;
            blockReasons.Add(reason);
            Emit("block", title, detail + " · 已立即终止进程树", "danger");
        }

        try
        {
            // 1) 低完整性目录；样本仍按原路径启动（窗口、命令行、文件名与双击一致），
            //    但当前工作目录指向可写的低完整性沙箱目录：样本释放的相对路径文件会落进沙箱，
            //    既能被实时事件流看见、触发蜜罐/批量改写阻断，也不会污染用户原目录。
            TryMarkLowIntegrity(runDir);
            string launchPath;
            string launchWorkDir = runDir;
            if (!string.IsNullOrEmpty(preferDiskSource) && File.Exists(preferDiskSource))
            {
                launchPath = preferDiskSource;
            }
            else
            {
                File.WriteAllBytes(samplePath, data);
                launchPath = samplePath;
            }

            // 防勒索蜜罐：样本如果尝试枚举/改写沙箱工作目录里的诱饵文件，立即终止进程树。
            var canaryDir = Path.Combine(runDir, "__WG_CANARY__");
            Directory.CreateDirectory(canaryDir);
            var canaryFiles = new[] { "重要资料-备份.txt", "合同扫描件-勿删.txt" };
            foreach (var canaryName in canaryFiles)
            {
                try
                {
                    File.WriteAllText(Path.Combine(canaryDir, canaryName),
                        "WindGird OneSync canary file. Do not modify. " + Guid.NewGuid().ToString("N"));
                }
                catch { }
            }
            var canaryHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var canaryName in canaryFiles)
            {
                try
                {
                    var canaryPath = Path.Combine(canaryDir, canaryName);
                    canaryHashes[canaryPath] = TrustStore.ComputeSha256File(canaryPath);
                }
                catch { }
            }
            var runStartedUtc = DateTime.UtcNow;

            // 2) 基线快照：启动项目录 + Run/RunOnce 注册表
            var startupBefore = SnapshotStartup();
            var runKeysBefore = SnapshotRunKeys();
            Emit("status", "沙箱环境已就绪", $"Low IL 低完整性 · Job 限制 12 进程 / 512 MB · 蜜罐 Canary × {canaryHashes.Count} · 工作目录 {launchWorkDir}", "ok");

            // 3) Job Object：关闭即杀、进程数 / 内存上限
            job = CreateSandboxJob();
            if (job == IntPtr.Zero)
            {
                throw new InvalidOperationException("CreateJobObject 失败：" + Marshal.GetLastWin32Error());
            }

            // 4) 挂起方式启动：V1.1 安全强化——只允许低完整性 + 受限令牌，失败直接拒绝运行（绝不回退普通令牌）
            if (!TryStartSuspended(launchPath, launchWorkDir, runDir, out hProcess, out hThread, out var startError))
            {
                throw new InvalidOperationException("无法在低完整性沙箱中启动样本，已拒绝执行（fail-closed）：" + startError);
            }

            if (!AssignProcessToJobObject(job, hProcess))
            {
                TerminateProcess(hProcess, 1);
                throw new InvalidOperationException("无法把样本进程加入 Job 沙箱，已拒绝执行：" + Marshal.GetLastWin32Error());
            }

            if (IsProcessInJob(hProcess, job, out var inJob) && !inJob)
            {
                TerminateProcess(hProcess, 1);
                throw new InvalidOperationException("样本进程未处于 Job 沙箱中，已拒绝执行。");
            }

            var rootPid = GetProcessId(hProcess);
            // 让样本进程拥有和正常双击启动一样的置前权限：否则样本窗口会被 WindGird 主窗口压在后面，
            // 看起来就像“沙箱里什么也没显示”。
            AllowSetForegroundWindow(rootPid);
            ResumeThread(hThread);
            executed = true;
            Emit("process", $"执行命令 · {sampleName}", $"PID {rootPid} · {launchPath}", "info");

            // 5) 观察窗口
            var tree = new Dictionary<uint, string> { [rootPid] = sampleName };
            var broughtSampleWindowToFront = false;
            var bringWindowDeadline = Environment.TickCount64 + 3000;
            var suspiciousChildren = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var allChildren = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var remoteEndpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rootExitTick = 0L;
            var iteration = 0;
            var deadline = unlimited ? long.MaxValue : Environment.TickCount64 + timeoutMs;
            var seenFiles = new Dictionary<string, (long Size, long LastWrite)>(StringComparer.OrdinalIgnoreCase);
            var fileChangeTimes = new Queue<DateTime>();
            var burstSeen = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            var lastRunKeys = new Dictionary<string, string>(runKeysBefore, StringComparer.OrdinalIgnoreCase);
            var lastStartup = startupBefore.ToDictionary(
                kv => kv.Key,
                kv => new HashSet<string>(kv.Value, StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

            void CheckCanary()
            {
                foreach (var (canaryPath, beforeHash) in canaryHashes)
                {
                    try
                    {
                        if (!File.Exists(canaryPath))
                        {
                            TriggerBlock("蜜罐文件被删除", $"Canary 诱饵文件消失：{Path.GetFileName(canaryPath)}", "删除/篡改蜜罐文件（疑似勒索行为）");
                            return;
                        }
                        var afterHash = TrustStore.ComputeSha256File(canaryPath);
                        if (!string.Equals(afterHash, beforeHash, StringComparison.OrdinalIgnoreCase))
                        {
                            TriggerBlock("蜜罐文件被改写", $"Canary 诱饵文件内容发生变化：{Path.GetFileName(canaryPath)}", "改写蜜罐文件（疑似勒索加密行为）");
                            return;
                        }
                    }
                    catch
                    {
                        // 单次读取失败不当作篡改
                    }
                }
            }

            void RegisterFileChange(string fullPath, string label, FileInfo info, bool isNew, (long Size, long LastWrite) oldState)
            {
                if (blockRequested) return;
                var now = DateTime.UtcNow;
                if (!burstSeen.TryGetValue(fullPath, out var lastBurst) || (now - lastBurst).TotalMilliseconds > 500)
                {
                    burstSeen[fullPath] = now;
                    fileChangeTimes.Enqueue(now);
                }
                while (fileChangeTimes.Count > 0 && (now - fileChangeTimes.Peek()).TotalSeconds > 2.0)
                {
                    fileChangeTimes.Dequeue();
                }
                if (fileChangeTimes.Count >= 8)
                {
                    TriggerBlock("阻断批量文件改写", "2 秒内检测到 " + fileChangeTimes.Count + " 次文件创建/修改，疑似批量加密或破坏行为", "批量文件快速改写（疑似勒索加密）");
                    return;
                }

                if (isNew)
                {
                    Emit("file", $"创建文件 · {label}", $"{FormatBytes(info.Length)} · {fullPath}", "info");
                }
                else
                {
                    Emit("file", $"修改文件 · {label}", $"{FormatBytes(oldState.Size)} → {FormatBytes(info.Length)} · {fullPath}", "info");
                }
            }

            void PollSandboxFiles()
            {
                if (blockRequested) return;
                CheckCanary();
                if (blockRequested) return;
                try
                {
                    foreach (var f in Directory.EnumerateFiles(runDir, "*", SearchOption.AllDirectories))
                    {
                        if (blockRequested) return;
                        var rel = Path.GetRelativePath(runDir, f);
                        if (string.Equals(rel, sampleName, StringComparison.OrdinalIgnoreCase)) continue;
                        if (rel.StartsWith("WebView2" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) continue;
                        if (rel.StartsWith("__WG_CANARY__", StringComparison.OrdinalIgnoreCase)) continue;
                        FileInfo info;
                        try { info = new FileInfo(f); } catch { continue; }
                        if (!info.Exists) continue;
                        var state = (info.Length, info.LastWriteTimeUtc.Ticks);
                        if (!seenFiles.TryGetValue(f, out var old))
                        {
                            seenFiles[f] = state;
                            RegisterFileChange(f, rel, info, true, default);
                        }
                        else if (old != state)
                        {
                            seenFiles[f] = state;
                            RegisterFileChange(f, rel, info, false, old);
                        }
                    }

                    // 原路径运行：同时盯住样本所在目录顶层的新增/改写文件（排除样本自身与自身日志）。
                    if (!blockRequested && !string.Equals(launchWorkDir, runDir, StringComparison.OrdinalIgnoreCase))
                    {
                        var count = 0;
                        foreach (var f in Directory.EnumerateFiles(launchWorkDir, "*", SearchOption.TopDirectoryOnly))
                        {
                            if (++count > 300 || blockRequested) break;
                            if (string.Equals(Path.GetFileName(f), sampleName, StringComparison.OrdinalIgnoreCase)) continue;
                            FileInfo info;
                            try { info = new FileInfo(f); } catch { continue; }
                            if (!info.Exists || info.LastWriteTimeUtc < runStartedUtc.AddSeconds(-1)) continue;
                            var state = (info.Length, info.LastWriteTimeUtc.Ticks);
                            if (!seenFiles.TryGetValue(f, out var old))
                            {
                                seenFiles[f] = state;
                                RegisterFileChange(f, Path.GetFileName(f), info, true, default);
                            }
                            else if (old != state)
                            {
                                seenFiles[f] = state;
                                RegisterFileChange(f, Path.GetFileName(f), info, false, old);
                            }
                        }
                    }
                }
                catch
                {
                    // 目录扫描失败不影响沙箱运行
                }
            }

            void PollRegistry()
            {
                if (blockRequested) return;
                try
                {
                    var nowKeys = SnapshotRunKeys();
                    foreach (var (key, value) in nowKeys)
                    {
                        if (!lastRunKeys.TryGetValue(key, out var old) || !string.Equals(old, value, StringComparison.Ordinal))
                        {
                            lastRunKeys[key] = value;
                            var show = value.Length > 120 ? value[..120] + "…" : value;
                            Emit("registry", "写入自启动注册表", $"{key} = {show}", "warn");
                            TriggerBlock("阻断自启动持久化", $"样本写入 Run/RunOnce：{key} = {show}", "写入自启动注册表");
                            return;
                        }
                    }

                    var nowStartup = SnapshotStartup();
                    foreach (var (dir, after) in nowStartup)
                    {
                        if (!lastStartup.TryGetValue(dir, out var beforeSet))
                        {
                            beforeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                            lastStartup[dir] = beforeSet;
                        }
                        var label = dir.Contains("ProgramData", StringComparison.OrdinalIgnoreCase) ? "公共启动项" : "用户启动项";
                        foreach (var name in after)
                        {
                            if (beforeSet.Add(name))
                            {
                                Emit("registry", $"写入启动项目录 · {label}", name, "warn");
                                TriggerBlock("阻断启动项持久化", $"样本写入启动项目录（{label}）：{name}", "写入启动项目录");
                                return;
                            }
                        }
                    }
                }
                catch
                {
                    // 注册表轮询失败不影响沙箱运行
                }
            }

            while (Environment.TickCount64 < deadline)
            {
                if (ct.IsCancellationRequested || blockRequested)
                {
                    break;
                }

                var procs = SnapshotProcesses();
                var added = false;
                do
                {
                    added = false;
                    foreach (var (pid, ppid, exe) in procs)
                    {
                        if (tree.ContainsKey(pid))
                        {
                            continue;
                        }

                        if (tree.ContainsKey(ppid))
                        {
                            tree[pid] = exe;
                            added = true;
                            var lower = exe.ToLowerInvariant();
                            if (pid != rootPid && !string.IsNullOrEmpty(exe))
                            {
                                allChildren.Add(exe);
                                var suspicious = IsSuspiciousChild(lower);
                                if (suspicious)
                                {
                                    suspiciousChildren.Add(exe);
                                }
                                var cmd = TryGetProcessCommandLine(pid);
                                var detail = $"PID {pid} · 父进程 {ppid}" + (string.IsNullOrWhiteSpace(cmd) ? string.Empty : $" · {cmd}");
                                Emit("process", $"执行命令 · {exe}", detail, suspicious ? "danger" : "info");
                                if (suspicious)
                                {
                                    TriggerBlock("阻断可疑子进程", $"样本拉起高风险子进程 {exe}（{detail}）", $"派生高风险子进程 {exe}");
                                }
                            }
                        }
                    }
                }
                while (added && !blockRequested);
                if (blockRequested) break;

                // 样本是 GUI 程序时，等它的首个顶层窗口出现后正常置前（像双击启动一样），
                // 不要让它被 WindGird 主窗口压在后面。
                if (!broughtSampleWindowToFront && Environment.TickCount64 < bringWindowDeadline &&
                    TryBringSampleWindowToFront(tree.Keys))
                {
                    broughtSampleWindowToFront = true;
                }

                // 网络连接：采样频率低一点
                if (iteration % 3 == 0)
                {
                    foreach (var ep in SnapshotRemoteEndpoints(tree.Keys))
                    {
                        if (remoteEndpoints.Add(ep))
                        {
                            Emit("network", "发起对外连接", ep, "warn");
                            if (IsHighRiskPort(ep))
                            {
                                TriggerBlock("阻断高危网络连接", $"样本连接高风险端口 {ep}", "连接高风险端口");
                                break;
                            }
                        }
                    }
                    PollSandboxFiles();
                    if (blockRequested) break;
                }

                if (iteration > 0 && iteration % 8 == 0)
                {
                    PollRegistry();
                    if (blockRequested) break;
                }

                // 根进程已退出且没有存活的子进程 → 提前结束
                if (WaitForSingleObject(hProcess, 0) == 0)
                {
                    if (rootExitTick == 0)
                    {
                        rootExitTick = Environment.TickCount64;
                    }
                    else if (Environment.TickCount64 - rootExitTick > 500)
                    {
                        var anyAlive = procs.Any(p => p.Pid != rootPid && tree.ContainsKey(p.Pid));
                        if (!anyAlive)
                        {
                            break;
                        }
                    }
                }

                iteration++;
                Thread.Sleep(80);
            }

            var canceled = ct.IsCancellationRequested && !blockRequested;

            // 6) 收尾：杀整棵进程树
            TerminateJobObject(job, 1);
            Thread.Sleep(120);
            if (hProcess != IntPtr.Zero)
            {
                WaitForSingleObject(hProcess, 500);
            }

            if (canceled)
            {
                throw new OperationCanceledException(ct);
            }

            if (!blockRequested)
            {
                PollSandboxFiles();
                PollRegistry();
            }
            Emit("status", blockRequested ? "已阻断并终止进程树" : "样本运行结束",
                blockRequested
                    ? $"{blockTitle} · 已自动终止整个 Job 进程树 · 总耗时 {sw.ElapsedMilliseconds} ms"
                    : $"低完整性进程树已收束 · 总耗时 {sw.ElapsedMilliseconds} ms",
                blockRequested ? "danger" : "info");

            // 7) 行为结算
            // 7.1 子进程
            foreach (var child in allChildren)
            {
                if (suspiciousChildren.Contains(child))
                {
                    score += 15;
                    reasons.Add($"派生可疑子进程：{child}");
                }
                else
                {
                    score += 6;
                    reasons.Add($"派生子进程：{child}");
                }
            }

            // 7.2 对外网络连接
            foreach (var ep in remoteEndpoints.Take(6))
            {
                score += 20;
                reasons.Add($"发起对外连接：{ep}");
            }

            // 7.3 自启动持久化：启动项目录
            var startupAfter = SnapshotStartup();
            foreach (var (dir, after) in startupAfter)
            {
                var before = startupBefore.TryGetValue(dir, out var b) ? b : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var label = dir.Contains("ProgramData", StringComparison.OrdinalIgnoreCase) ? "公共启动项" : "用户启动项";
                foreach (var name in after)
                {
                    if (!before.Contains(name))
                    {
                        score += 45;
                        reasons.Add($"写入启动项目录（{label}）：{name}");
                    }
                }
            }

            // 7.4 自启动持久化：Run / RunOnce
            var runKeysAfter = SnapshotRunKeys();
            foreach (var (key, value) in runKeysAfter)
            {
                if (!runKeysBefore.TryGetValue(key, out var old) || !string.Equals(old, value, StringComparison.Ordinal))
                {
                    score += 45;
                    var show = value.Length > 80 ? value[..80] + "…" : value;
                    reasons.Add($"写入自启动注册表：{key} = {show}");
                }
            }

            // 7.5 沙箱目录里释放的文件 / 自删除
            var droppedAll = 0;
            try
            {
                foreach (var f in Directory.EnumerateFiles(runDir, "*", SearchOption.AllDirectories))
                {
                    var rel = Path.GetRelativePath(runDir, f);
                    if (string.Equals(rel, sampleName, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    // WebView2 运行时自己生成的数据目录、以及沙箱自己放的 Canary 蜜罐都不算样本释放的文件
                    if (rel.StartsWith("WebView2" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
                        rel.StartsWith("__WG_CANARY__", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    droppedAll++;
                    var fext = Path.GetExtension(f).ToLowerInvariant();
                    var isExec = fext is ".exe" or ".dll" or ".scr" or ".com" or ".bat" or ".cmd" or ".ps1" or ".vbs" or ".js" or ".hta" or ".lnk";
                    if (isExec)
                    {
                        score += 15;
                        reasons.Add($"释放可执行文件：{rel}");
                    }
                    else if (droppedAll <= 4)
                    {
                        score += 3;
                        reasons.Add($"生成文件：{rel}");
                    }
                }
            }
            catch
            {
                // 枚举失败忽略
            }

            try
            {
                if (!File.Exists(launchPath))
                {
                    score += 20;
                    reasons.Add("样本运行后自删除");
                }
            }
            catch
            {
                // ignore
            }

            if (blockRequested)
            {
                score += 70;
                foreach (var br in blockReasons)
                {
                    reasons.Insert(0, "已阻断：" + br);
                }
            }

            score = Math.Min(100, score);
            var verdict = blockRequested || score >= 45 ? "malicious" : score >= 15 ? "suspicious" : "clean";
            var seconds = timeoutMs / 1000.0;
            var summary = reasons.Count > 0
                ? (blockRequested ? "实时阻断分析：" : "动态行为分析：") + string.Join("；", reasons)
                : unlimited
                    ? "动态行为分析（无时间限制，运行至退出）：未发现子进程、对外连接、自启动写入或释放文件等异常行为"
                    : $"动态行为分析（观察 {seconds:0.#} 秒）：未发现子进程、对外连接、自启动写入或释放文件等异常行为";

            return new SandboxResult
            {
                Verdict = verdict,
                Score = score,
                Method = "dynamic",
                Executed = executed,
                Blocked = blockRequested,
                Reasons = reasons,
                BlockReasons = blockReasons,
                Summary = summary,
                ElapsedMs = sw.ElapsedMilliseconds
            };
        }
        finally
        {
            try
            {
                if (job != IntPtr.Zero)
                {
                    TerminateJobObject(job, 1);
                }
            }
            catch
            {
                // ignore
            }

            if (hThread != IntPtr.Zero) CloseHandle(hThread);
            if (hProcess != IntPtr.Zero) CloseHandle(hProcess);
            if (job != IntPtr.Zero) CloseHandle(job);

            // 杀完立刻删目录；进程退出可能有延迟，重试几次
            for (var i = 0; i < 6; i++)
            {
                try
                {
                    if (Directory.Exists(runDir))
                    {
                        Directory.Delete(runDir, recursive: true);
                    }

                    break;
                }
                catch
                {
                    Thread.Sleep(120);
                }
            }
        }
    }

    private static string SafeSampleName(string fileName)
    {
        var name = Path.GetFileName(fileName);
        if (string.IsNullOrWhiteSpace(name))
        {
            return "sample.exe";
        }

        foreach (var c in Path.GetInvalidFileNameChars())
        {
            name = name.Replace(c, '_');
        }

        var ext = Path.GetExtension(name).ToLowerInvariant();
        if (ext is not (".exe" or ".scr" or ".com"))
        {
            name = (string.IsNullOrEmpty(name) ? "sample" : Path.GetFileNameWithoutExtension(name)) + ".exe";
        }

        return name;
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return (bytes / 1024.0).ToString("0.#") + " KB";
        if (bytes < 1024L * 1024 * 1024) return (bytes / 1024.0 / 1024.0).ToString("0.##") + " MB";
        return (bytes / 1024.0 / 1024.0 / 1024.0).ToString("0.##") + " GB";
    }

    private static string TryGetProcessCommandLine(uint pid)
    {
        var h = IntPtr.Zero;
        try
        {
            h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
            if (h == IntPtr.Zero) return string.Empty;
            var status = NtQueryInformationProcess(h, 60 /* ProcessCommandLineInformation */, IntPtr.Zero, 0, out var needed);
            if (status != unchecked((int)0xC0000004) || needed <= 0 || needed > 65536) return string.Empty;
            var buf = Marshal.AllocHGlobal(needed);
            try
            {
                status = NtQueryInformationProcess(h, 60, buf, needed, out _);
                if (status != 0) return string.Empty;
                var byteLength = (int)Marshal.ReadInt16(buf, 0);
                var ptrOffset = IntPtr.Size == 8 ? 8 : 4;
                var remotePtr = Marshal.ReadIntPtr(buf, ptrOffset);
                if (byteLength <= 0 || remotePtr == IntPtr.Zero) return string.Empty;
                var textBuf = Marshal.AllocHGlobal(byteLength);
                try
                {
                    if (!ReadProcessMemory(h, remotePtr, textBuf, (UIntPtr)byteLength, out _)) return string.Empty;
                    var cmd = Marshal.PtrToStringUni(textBuf, byteLength / 2);
                    if (string.IsNullOrWhiteSpace(cmd)) return string.Empty;
                    cmd = cmd.Replace('\0', ' ').Trim();
                    return cmd.Length > 400 ? cmd[..400] + "…" : cmd;
                }
                finally
                {
                    Marshal.FreeHGlobal(textBuf);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        catch
        {
            return string.Empty;
        }
        finally
        {
            if (h != IntPtr.Zero) CloseHandle(h);
        }
    }

    private static bool IsSuspiciousChild(string lowerExe) => lowerExe is
        "cmd.exe" or "powershell.exe" or "pwsh.exe" or "wscript.exe" or "cscript.exe" or
        "mshta.exe" or "regsvr32.exe" or "rundll32.exe" or "certutil.exe" or "bitsadmin.exe" or
        "schtasks.exe" or "sc.exe" or "wmic.exe" or "curl.exe" or "taskkill.exe" or "net.exe" or "net1.exe";

    private static bool IsHighRiskPort(string endpoint)
    {
        try
        {
            var idx = endpoint.LastIndexOf(':');
            if (idx < 0 || idx + 1 >= endpoint.Length) return false;
            if (!int.TryParse(endpoint[(idx + 1)..], out var port)) return false;
            return port is 23 or 135 or 139 or 445 or 1337 or 2323 or 3389 or 4444 or 5555 or 6666 or 6667 or 31337;
        }
        catch
        {
            return false;
        }
    }

    // ================= 注册表快照（P/Invoke，避免依赖 Microsoft.Win32.Registry 包） =================

    private static readonly (IntPtr Hive, string Label, string SubKey)[] RunKeyTargets =
    [
        (new IntPtr(unchecked((int)0x80000001)), "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (new IntPtr(unchecked((int)0x80000001)), "HKCU", @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (new IntPtr(unchecked((int)0x80000002)), "HKLM", @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (new IntPtr(unchecked((int)0x80000002)), "HKLM", @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (new IntPtr(unchecked((int)0x80000002)), "HKLM", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (new IntPtr(unchecked((int)0x80000002)), "HKLM", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce")
    ];

    private static Dictionary<string, string> SnapshotRunKeys()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hive, label, sub) in RunKeyTargets)
        {
            try
            {
                if (RegOpenKeyExW(hive, sub, 0, 0x20019 /* KEY_READ */, out var hKey) != 0)
                {
                    continue;
                }

                try
                {
                    for (uint idx = 0; ; idx++)
                    {
                        var nameLen = 512u;
                        var sb = new StringBuilder((int)nameLen);
                        uint dataLen = 0;
                        var type = 0u;
                        var rc = RegEnumValueW(hKey, idx, sb, ref nameLen, IntPtr.Zero, out type, IntPtr.Zero, ref dataLen);
                        if (rc == 259 /* ERROR_NO_MORE_ITEMS */)
                        {
                            break;
                        }

                        if (rc != 0 && rc != 234 /* ERROR_MORE_DATA */)
                        {
                            break;
                        }

                        sb.Clear();
                        nameLen = 512;
                        if (dataLen == 0 || dataLen > 64 * 1024)
                        {
                            // 空值也记录个占位，防止漏掉新建空值
                            result[$"{label}\\{sub}\\{sb}"] = string.Empty;
                            continue;
                        }

                        var buf = Marshal.AllocHGlobal((int)dataLen);
                        try
                        {
                            var rc2 = RegEnumValueW(hKey, idx, sb, ref nameLen, IntPtr.Zero, out type, buf, ref dataLen);
                            if (rc2 == 0)
                            {
                                var value = type switch
                                {
                                    1 => Marshal.PtrToStringUni(buf) ?? string.Empty, // REG_SZ
                                    2 => Marshal.PtrToStringUni(buf) ?? string.Empty, // REG_EXPAND_SZ
                                    _ => $"<type {type}, {dataLen} bytes>"
                                };
                                result[$"{label}\\{sub}\\{sb}"] = value;
                            }
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(buf);
                        }
                    }
                }
                finally
                {
                    RegCloseKey(hKey);
                }
            }
            catch
            {
                // 读不到某个键就跳过
            }
        }

        return result;
    }

    private static Dictionary<string, HashSet<string>> SnapshotStartup()
    {
        var map = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var dir in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                     Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
                 })
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                {
                    foreach (var f in Directory.EnumerateFiles(dir))
                    {
                        set.Add(Path.GetFileName(f));
                    }
                }
            }
            catch
            {
                // ignore
            }

            map[dir] = set;
        }

        return map;
    }

    // ================= 进程枚举 =================

    private static List<(uint Pid, uint Ppid, string Exe)> SnapshotProcesses()
    {
        var list = new List<(uint, uint, string)>();
        var snap = CreateToolhelp32Snapshot(0x00000002 /* TH32CS_SNAPPROCESS */, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
        {
            return list;
        }

        try
        {
            var pe = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (Process32FirstW(snap, ref pe))
            {
                do
                {
                    list.Add((pe.th32ProcessID, pe.th32ParentProcessID, pe.szExeFile ?? string.Empty));
                }
                while (Process32NextW(snap, ref pe));
            }
        }
        finally
        {
            CloseHandle(snap);
        }

        return list;
    }

    // ================= 网络连接枚举 =================

    private static List<string> SnapshotRemoteEndpoints(IEnumerable<uint> pids)
    {
        var pidSet = new HashSet<uint>(pids);
        var list = new List<string>();
        try
        {
            // IPv4
            foreach (var row in EnumerateTcp4())
            {
                if (!pidSet.Contains(row.Pid) || row.State == 2 /* LISTEN */)
                {
                    continue;
                }

                if (row.RemoteAddr == 0 || row.RemotePort == 0)
                {
                    continue;
                }

                var ip = new IPAddress(new[]
                {
                    (byte)(row.RemoteAddr & 0xFF),
                    (byte)((row.RemoteAddr >> 8) & 0xFF),
                    (byte)((row.RemoteAddr >> 16) & 0xFF),
                    (byte)((row.RemoteAddr >> 24) & 0xFF)
                });
                if (IPAddress.IsLoopback(ip))
                {
                    continue;
                }

                var port = (ushort)(((row.RemotePort & 0xFF) << 8) | ((row.RemotePort >> 8) & 0xFF));
                list.Add($"{ip}:{port}");
            }

            // IPv6（只取非回环、非链路本地）
            foreach (var row in EnumerateTcp6())
            {
                if (!pidSet.Contains(row.Pid) || row.State == 2)
                {
                    continue;
                }

                if (row.RemotePort == 0 || row.RemoteAddr.All(b => b == 0))
                {
                    continue;
                }

                var ip = new IPAddress(row.RemoteAddr);
                if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast)
                {
                    continue;
                }

                var port = (ushort)(((row.RemotePort & 0xFF) << 8) | ((row.RemotePort >> 8) & 0xFF));
                list.Add($"[{ip}]:{port}");
            }
        }
        catch
        {
            // 枚举失败忽略
        }

        return list;
    }

    private struct Tcp4Row
    {
        public uint State;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint Pid;
    }

    private static List<Tcp4Row> EnumerateTcp4()
    {
        var rows = new List<Tcp4Row>();
        var size = 0;
        var af = 2; // AF_INET
        var tableClass = 5; // TCP_TABLE_OWNER_PID_ALL
        var rc = GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, tableClass, 0);
        if (rc != 122 /* ERROR_INSUFFICIENT_BUFFER */ || size <= 0)
        {
            return rows;
        }

        var buf = Marshal.AllocHGlobal(size);
        try
        {
            rc = GetExtendedTcpTable(buf, ref size, false, af, tableClass, 0);
            if (rc != 0)
            {
                return rows;
            }

            var count = Marshal.ReadInt32(buf);
            var ptr = IntPtr.Add(buf, 4);
            var rowSize = 24; // 6 * uint
            for (var i = 0; i < count; i++)
            {
                var p = IntPtr.Add(ptr, i * rowSize);
                rows.Add(new Tcp4Row
                {
                    State = (uint)Marshal.ReadInt32(p, 0),
                    RemoteAddr = (uint)Marshal.ReadInt32(p, 12),
                    RemotePort = (uint)Marshal.ReadInt32(p, 16),
                    Pid = (uint)Marshal.ReadInt32(p, 20)
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }

        return rows;
    }

    private struct Tcp6Row
    {
        public byte[] RemoteAddr;
        public uint RemotePort;
        public uint State;
        public uint Pid;
    }

    private static List<Tcp6Row> EnumerateTcp6()
    {
        var rows = new List<Tcp6Row>();
        var size = 0;
        var af = 23; // AF_INET6
        var tableClass = 5;
        var rc = GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, tableClass, 0);
        if (rc != 122 || size <= 0)
        {
            return rows;
        }

        var buf = Marshal.AllocHGlobal(size);
        try
        {
            rc = GetExtendedTcpTable(buf, ref size, false, af, tableClass, 0);
            if (rc != 0)
            {
                return rows;
            }

            var count = Marshal.ReadInt32(buf);
            var ptr = IntPtr.Add(buf, 4);
            // MIB_TCP6ROW_OWNER_PID: 16 + 4 + 4 + 16 + 4 + 4 + 4 + 4 = 56 bytes
            const int rowSize = 56;
            for (var i = 0; i < count; i++)
            {
                var p = IntPtr.Add(ptr, i * rowSize);
                var remote = new byte[16];
                Marshal.Copy(IntPtr.Add(p, 24), remote, 0, 16);
                var remotePort = (uint)Marshal.ReadInt32(p, 44);
                var state = (uint)Marshal.ReadInt32(p, 48);
                var pid = (uint)Marshal.ReadInt32(p, 52);
                rows.Add(new Tcp6Row { RemoteAddr = remote, RemotePort = remotePort, State = state, Pid = pid });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }

        return rows;
    }

    // ================= 进程启动（低完整性 / Job） =================

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    /// <summary>找到样本进程树的第一个可见主窗口，把它正常置前（不置顶、不改尺寸位置）。</summary>
    private static bool TryBringSampleWindowToFront(ICollection<uint> pids)
    {
        var target = IntPtr.Zero;
        EnumWindows((h, _) =>
        {
            if (!IsWindowVisible(h))
            {
                return true;
            }
            if (GetWindow(h, 4 /* GW_OWNER */) != IntPtr.Zero)
            {
                return true;
            }
            GetWindowThreadProcessId(h, out var pid);
            if (pid == 0 || !pids.Contains(pid) || GetWindowTextLengthW(h) == 0)
            {
                return true;
            }
            target = h;
            return false;
        }, IntPtr.Zero);

        if (target == IntPtr.Zero)
        {
            return false;
        }

        SetWindowPos(target, IntPtr.Zero /* HWND_TOP */, 0, 0, 0, 0,
            0x0001 /* SWP_NOSIZE */ | 0x0002 /* SWP_NOMOVE */ | 0x0040 /* SWP_SHOWWINDOW */);
        SetForegroundWindow(target);
        return true;
    }

    private static IntPtr CreateSandboxJob()
    {
        var job = CreateJobObjectW(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
        {
            return IntPtr.Zero;
        }

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags =
            0x00002000 /* KILL_ON_JOB_CLOSE */ |
            0x00000008 /* ACTIVE_PROCESS */ |
            0x00000020 /* PRIORITY_CLASS */ |
            0x00000200 /* JOB_MEMORY */ |
            0x00000100 /* PROCESS_MEMORY */ |
            0x00000400 /* DIE_ON_UNHANDLED_EXCEPTION */;
        // 明确不设置 BREAKAWAY_OK / SILENT_BREAKAWAY_OK：沙箱内任何进程都不能脱离 Job 逃逸。
        info.BasicLimitInformation.ActiveProcessLimit = 12;
        info.JobMemoryLimit = new UIntPtr(512UL * 1024 * 1024);
        info.ProcessMemoryLimit = new UIntPtr(256UL * 1024 * 1024);
        info.BasicLimitInformation.PriorityClass = 0x00004000; // BELOW_NORMAL_PRIORITY_CLASS

        var size = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        var ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            if (!SetInformationJobObject(job, 9 /* JobObjectExtendedLimitInformation */, ptr, (uint)size))
            {
                // 部分限制项在旧系统不支持时退回最小集合
                var minimal = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                minimal.BasicLimitInformation.LimitFlags = 0x00002000;
                Marshal.StructureToPtr(minimal, ptr, false);
                SetInformationJobObject(job, 9, ptr, (uint)size);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        // 不再设置 JobObjectBasicUIRestrictions：可视化沙箱要求样本像正常直接运行一样显示窗口，
        // 禁止访问桌面 / USER 句柄会导致 GUI 程序黑屏或无窗口，与“直接启动程序”的预期不符。
        // 隔离仍由低完整性受限令牌 + Job 内存/进程数限制 + KILL_ON_JOB_CLOSE 保证。

        return job;
    }

    /// <summary>
    /// 构造传给沙箱子进程的环境块：提供低完整性可写的 TEMP 与 Edge WebView2 用户数据目录，
    /// 并自动指定已安装的 WebView2 Runtime 目录，避免需要 WebView2 的程序在沙箱里初始化失败。
    /// </summary>
    private static IntPtr BuildSandboxEnvironmentBlock(string runDir)
    {
        try
        {
            var tempDir = Path.Combine(runDir, "Temp");
            var webView2DataDir = Path.Combine(runDir, "WebView2");
            Directory.CreateDirectory(tempDir);
            Directory.CreateDirectory(webView2DataDir);
            TryMarkLowIntegrity(tempDir);
            TryMarkLowIntegrity(webView2DataDir);

            var vars = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
            {
                if (entry.Key is string k && entry.Value is string v)
                {
                    vars[k] = v;
                }
            }

            vars["TEMP"] = tempDir;
            vars["TMP"] = tempDir;
            vars["WEBVIEW2_USER_DATA_FOLDER"] = webView2DataDir;
            var runtime = FindWebView2RuntimeFolder();
            if (!string.IsNullOrEmpty(runtime))
            {
                vars["WEBVIEW2_BROWSER_EXECUTABLE_FOLDER"] = runtime;
            }

            var sb = new StringBuilder();
            foreach (var kv in vars)
            {
                sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            }
            sb.Append('\0');
            return Marshal.StringToHGlobalUni(sb.ToString());
        }
        catch
        {
            return IntPtr.Zero;
        }
    }

    /// <summary>定位本机已安装的 Edge WebView2 Runtime（优先使用环境变量里显式指定的路径）。</summary>
    private static string? FindWebView2RuntimeFolder()
    {
        var preset = Environment.GetEnvironmentVariable("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER");
        if (!string.IsNullOrWhiteSpace(preset) && File.Exists(Path.Combine(preset, "msedgewebview2.exe")))
        {
            return preset;
        }

        var roots = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft", "EdgeWebView", "Application"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Microsoft", "EdgeWebView", "Application"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "EdgeWebView", "Application")
        };

        string? best = null;
        var bestVersion = new Version(0, 0, 0, 0);
        foreach (var root in roots)
        {
            try
            {
                if (!Directory.Exists(root)) continue;
                foreach (var dir in Directory.EnumerateDirectories(root))
                {
                    if (!File.Exists(Path.Combine(dir, "msedgewebview2.exe"))) continue;
                    var name = Path.GetFileName(dir);
                    var version = Version.TryParse(name, out var parsed) ? parsed : new Version(0, 0, 0, 0);
                    if (best is null || version > bestVersion)
                    {
                        best = dir;
                        bestVersion = version;
                    }
                }
            }
            catch
            {
                // 某个目录不可访问时继续找其他安装位置
            }
        }

        return best;
    }

    private static bool TryStartSuspended(string samplePath, string workDir, string runDir, out IntPtr hProcess, out IntPtr hThread, out string error)
    {
        hProcess = IntPtr.Zero;
        hThread = IntPtr.Zero;
        error = string.Empty;
        var cmd = new StringBuilder("\"" + samplePath + "\"");
        // 可视化沙箱：不要 CREATE_NO_WINDOW —— 样本应按正常直接运行的样子显示窗口。
        const uint flags = 0x00000004u /* CREATE_SUSPENDED */ |
                           0x00000200u /* CREATE_NEW_PROCESS_GROUP */ | 0x00004000u /* BELOW_NORMAL_PRIORITY_CLASS */ |
                           0x00000400u /* CREATE_UNICODE_ENVIRONMENT */;
        var si = new STARTUPINFOW { cb = (uint)Marshal.SizeOf<STARTUPINFOW>() };

        // 只允许低完整性令牌启动；绝不回退到普通令牌，防止样本以用户权限逃逸沙箱
        var lowToken = TryCreateLowIntegrityToken(out error);
        if (lowToken == IntPtr.Zero)
        {
            return false;
        }

        var envBlock = BuildSandboxEnvironmentBlock(runDir);
        try
        {
            if (CreateProcessAsUserW(lowToken, null, cmd, IntPtr.Zero, IntPtr.Zero, false, flags, envBlock, workDir, ref si, out var pi))
            {
                hProcess = pi.hProcess;
                hThread = pi.hThread;
                return true;
            }

            var err = Marshal.GetLastWin32Error();
            error = $"CreateProcessAsUser 失败（Win32 {err}：{new System.ComponentModel.Win32Exception(err).Message}）";
            return false;
        }
        finally
        {
            if (envBlock != IntPtr.Zero) Marshal.FreeHGlobal(envBlock);
            CloseHandle(lowToken);
        }
    }

    private static IntPtr TryCreateLowIntegrityToken(out string error)
    {
        error = string.Empty;
        IntPtr hToken = IntPtr.Zero;
        IntPtr restricted = IntPtr.Zero;
        IntPtr pSid = IntPtr.Zero;
        IntPtr ptr = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), 0x0001 /* ASSIGN_PRIMARY */ | 0x0002 /* DUPLICATE */ | 0x0008 /* QUERY */ | 0x0080 /* ADJUST_DEFAULT */ | 0x0100 /* ADJUST_SESSIONID */, out hToken))
            {
                error = "OpenProcessToken 失败（Win32 " + Marshal.GetLastWin32Error() + "）";
                return IntPtr.Zero;
            }

            // 必须直接从当前进程主令牌派生受限令牌：CreateProcessAsUser 只在令牌是调用方主令牌的
            // restricted version 时才免去 SeAssignPrimaryToken 特权；先 DuplicateTokenEx 再限制会丢掉这层关系，
            // 普通（非提权）用户下会稳定报 1314 ERROR_PRIVILEGE_NOT_HELD。
            if (!CreateRestrictedToken(hToken, 0x00000001 /* DISABLE_MAX_PRIVILEGE */, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out restricted))
            {
                error = "CreateRestrictedToken 失败（Win32 " + Marshal.GetLastWin32Error() + "）";
                return IntPtr.Zero;
            }

            if (!ConvertStringSidToSidW("S-1-16-4096" /* Low integrity */, out pSid))
            {
                error = "ConvertStringSidToSid 失败（Win32 " + Marshal.GetLastWin32Error() + "）";
                return IntPtr.Zero;
            }

            // TOKEN_MANDATORY_LABEL 的 SID 必须紧跟在结构体后面，缓冲区长度 = 结构体 + SID 长度
            var structSize = Marshal.SizeOf<TOKEN_MANDATORY_LABEL>();
            var sidLen = (int)GetLengthSid(pSid);
            var total = structSize + sidLen;
            ptr = Marshal.AllocHGlobal(total);
            for (var i = 0; i < total; i++) Marshal.WriteByte(ptr, i, 0);
            var sidAt = IntPtr.Add(ptr, structSize);
            var sidBytes = new byte[sidLen];
            Marshal.Copy(pSid, sidBytes, 0, sidLen);
            Marshal.Copy(sidBytes, 0, sidAt, sidLen);
            Marshal.WriteIntPtr(ptr, 0, sidAt);
            Marshal.WriteInt32(ptr, IntPtr.Size, 0x00000020 /* SE_GROUP_INTEGRITY */);

            if (!SetTokenInformation(restricted, 25 /* TokenIntegrityLevel */, ptr, (uint)total))
            {
                error = "SetTokenInformation(TokenIntegrityLevel) 失败（Win32 " + Marshal.GetLastWin32Error() + "）";
                return IntPtr.Zero;
            }

            var result = restricted;
            restricted = IntPtr.Zero;
            return result;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return IntPtr.Zero;
        }
        finally
        {
            if (ptr != IntPtr.Zero) Marshal.FreeHGlobal(ptr);
            if (pSid != IntPtr.Zero) LocalFree(pSid);
            if (restricted != IntPtr.Zero) CloseHandle(restricted);
            if (hToken != IntPtr.Zero) CloseHandle(hToken);
        }
    }

    /// <summary>用 icacls 把沙箱目录标成低完整性，低完整性进程才能在里面写释放文件。</summary>
    private static void TryMarkLowIntegrity(string dir)
    {
        try
        {
            var psi = new ProcessStartInfo("icacls.exe", $"\"{dir}\" /setintegritylevel (OI)(CI)Low")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            if (p is not null)
            {
                p.WaitForExit(3000);
            }
        }
        catch
        {
            // 标不上也不阻塞：低完整性进程只是写不进这个目录
        }
    }

    // ================= P/Invoke =================

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_UI_RESTRICTIONS
    {
        public uint UiRestrictions;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOW
    {
        public uint cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow;
        public ushort cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }
[StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_MANDATORY_LABEL
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpInfo, uint cbInfo);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(uint dwProcessId);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextLengthW(IntPtr hWnd);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr hThread);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll")]
    private static extern uint GetProcessId(IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, IntPtr lpBuffer, UIntPtr dwSize, out UIntPtr lpNumberOfBytesRead);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass, IntPtr processInformation, int processInformationLength, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessW(string? lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFOW lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUserW(IntPtr hToken, string? lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFOW lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes,
        int impersonationLevel, int tokenType, out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertStringSidToSidW(string stringSid, out IntPtr sid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateRestrictedToken(IntPtr existingTokenHandle, uint flags,
        uint disableSidCount, IntPtr sidsToDisable, uint deletePrivilegeCount, IntPtr privilegesToDelete,
        uint restrictedSidCount, IntPtr sidsToRestrict, out IntPtr newTokenHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(IntPtr processHandle, IntPtr jobHandle, out bool result);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr hProcess, uint exitCode);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(IntPtr tokenHandle, int tokenInformationClass, IntPtr tokenInformation, uint tokenInformationLength);

    [DllImport("advapi32.dll")]
    private static extern uint GetLengthSid(IntPtr pSid);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int RegOpenKeyExW(IntPtr hKey, string lpSubKey, uint ulOptions, uint samDesired, out IntPtr phkResult);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int RegEnumValueW(IntPtr hKey, uint dwIndex, StringBuilder lpValueName, ref uint lpcchValueName,
        IntPtr lpReserved, out uint lpType, IntPtr lpData, ref uint lpcbData);

    [DllImport("advapi32.dll")]
    private static extern int RegCloseKey(IntPtr hKey);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, int reserved);
}