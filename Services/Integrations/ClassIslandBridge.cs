using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
using WindGird.UI.Services.Wpf;

namespace WindGird.UI.Services.Integrations;

/// <summary>
/// WindGird 与 ClassIsland 插件之间的本地文件桥：
/// 主程序把流体云事件写入 state.json（原子替换），插件轮询后通过 ClassIsland 提醒展示，
/// 或在“隐藏 ClassIsland 后显示流体云”模式下临时隐藏 ClassIsland 主窗口、结束后恢复。
/// 不开放端口、不需要管理员权限，且插件未运行时会自动回退到 WindGird 自身流体云。
/// </summary>
public static class ClassIslandBridge
{
    public const string ModeAuto = "auto";
    public const string ModeUseCi = "use_ci";
    public const string ModeHideCi = "hide_ci";
    public const string ModeOff = "off";
    public const string PluginId = "windgird.classisland";

    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private static long _seq;
    private static long _lastWriteTick;
    private static BridgeState? _pendingState;
    private static bool _flushScheduled;
    private static long _heartbeatCheckTick;
    private static bool _heartbeatHealthy;
    private static bool _pluginInstallChecked;
    private static DateTime _pluginInstallCheckUtc = DateTime.MinValue;
    private static bool _hideCiEngaged;

    public static string BridgeDir => Path.Combine(AppSettings.DataDirectory, "classisland-bridge");
    public static string StatePath => Path.Combine(BridgeDir, "state.json");
    public static string HeartbeatPath => Path.Combine(BridgeDir, "plugin.json");

    private sealed class BridgeState
    {
        public long Seq { get; set; }
        public bool Active { get; set; }
        public string Mode { get; set; } = ModeOff;
        public string EventName { get; set; } = "";
        public string Content { get; set; } = "";
        public string Kind { get; set; } = "info";
        public bool Sticky { get; set; }
        public long Timestamp { get; set; }
    }

    private sealed class Heartbeat
    {
        public string Plugin { get; set; } = "";
        public string Version { get; set; } = "";
        public int Pid { get; set; }
        public long Timestamp { get; set; }
        public long LastSeq { get; set; }
    }

    /// <summary>界面显示用的 ClassIsland 协作模式索引：0 自动 / 1 用 CI 显示 / 2 隐藏 CI 显示流体云 / 3 关闭。</summary>
    public static int ModeIndex => AppSettings.Current.ClassIslandMode?.Trim().ToLowerInvariant() switch
    {
        ModeUseCi => 1,
        ModeHideCi => 2,
        ModeOff => 3,
        _ => 0
    };

    public static string ModeFromIndex(int index) => index switch
    {
        1 => ModeUseCi,
        2 => ModeHideCi,
        3 => ModeOff,
        _ => ModeAuto
    };

    public static string Mode => AppSettings.Current.ClassIslandMode?.Trim().ToLowerInvariant() switch
    {
        ModeUseCi => ModeUseCi,
        ModeHideCi => ModeHideCi,
        ModeOff => ModeOff,
        _ => ModeAuto
    };

    /// <summary>ClassIsland 插件是否在线（心跳文件在 8 秒内更新）。</summary>
    public static bool IsPluginHealthy
    {
        get
        {
            var now = Environment.TickCount64;
            if (now - _heartbeatCheckTick < 1000)
            {
                return _heartbeatHealthy;
            }
            _heartbeatCheckTick = now;
            _heartbeatHealthy = CheckHeartbeat();
            return _heartbeatHealthy;
        }
    }

    private static bool CheckHeartbeat()
    {
        try
        {
            if (!File.Exists(HeartbeatPath)) return false;
            var info = new FileInfo(HeartbeatPath);
            if (DateTime.UtcNow - info.LastWriteTimeUtc > TimeSpan.FromSeconds(8)) return false;
            var json = File.ReadAllText(HeartbeatPath);
            var hb = JsonSerializer.Deserialize<Heartbeat>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (hb is null || !string.Equals(hb.Plugin, PluginId, StringComparison.OrdinalIgnoreCase)) return false;
            return DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - hb.Timestamp < 8000;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>当前实际生效的模式：auto 只有在插件在线时才启用 CI，否则回退到 WindGird 流体云。</summary>
    public static string EffectiveMode
    {
        get
        {
            var mode = Mode;
            if (mode == ModeOff) return ModeOff;
            if (mode == ModeAuto) return IsPluginHealthy ? ModeUseCi : ModeOff;
            return mode;
        }
    }

    public static void PublishFluidActive(string eventName, string content, string kind, bool sticky)
    {
        var mode = EffectiveMode;
        if (mode == ModeOff)
        {
            // 之前若处于“隐藏 CI”状态，事件结束时需要恢复。
            if (_hideCiEngaged)
            {
                PublishState(ModeOff, false, "", "", "info", false, force: true);
            }
            return;
        }

        _hideCiEngaged = mode == ModeHideCi;
        PublishState(mode, true, eventName ?? "", content ?? "", kind ?? "info", sticky, force: false);
    }

    public static void PublishFluidHidden()
    {
        if (!_hideCiEngaged)
        {
            return;
        }
        _hideCiEngaged = false;
        PublishState(ModeHideCi, false, "", "", "info", false, force: true);
    }

    /// <summary>设置页切换模式时调用：立即通知插件切换或恢复被隐藏的 CI 窗口。</summary>
    public static void OnModeChanged()
    {
        EnsurePluginInstalled();
        var mode = EffectiveMode;
        if (mode == ModeOff)
        {
            if (_hideCiEngaged)
            {
                _hideCiEngaged = false;
                PublishState(ModeOff, false, "", "", "info", false, force: true);
            }
            return;
        }
        if (mode != ModeHideCi && _hideCiEngaged)
        {
            _hideCiEngaged = false;
            PublishState(mode, false, "", "", "info", false, force: true);
        }
        else
        {
            // 写入当前模式，插件据此决定是否接管/隐藏。
            PublishState(mode, false, "", "", "info", false, force: true);
        }
    }

    private static void PublishState(string mode, bool active, string eventName, string content, string kind, bool sticky, bool force)
    {
        var state = new BridgeState
        {
            Seq = Interlocked.Increment(ref _seq),
            Active = active,
            Mode = mode,
            EventName = eventName,
            Content = content,
            Kind = kind,
            Sticky = sticky,
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
        };

        lock (Gate)
        {
            var now = Environment.TickCount64;
            // 扫描进度可能几十毫秒更新一次，文件桥最多 250ms 写一次，避免无谓的磁盘写入。
            if (!force && active && kind is "info" or "clean" && now - _lastWriteTick < 250)
            {
                _pendingState = state;
                if (!_flushScheduled)
                {
                    _flushScheduled = true;
                    _ = Task.Run(async () =>
                    {
                        try { await Task.Delay(260).ConfigureAwait(false); }
                        finally
                        {
                            BridgeState? latest = null;
                            lock (Gate)
                            {
                                _flushScheduled = false;
                                latest = _pendingState;
                                _pendingState = null;
                            }
                            if (latest is not null)
                            {
                                WriteState(latest);
                            }
                        }
                    });
                }
                return;
            }
            _pendingState = null;
            _lastWriteTick = now;
            WriteState(state);
        }
    }

    private static void WriteState(BridgeState state)
    {
        try
        {
            Directory.CreateDirectory(BridgeDir);
            var tmp = StatePath + "." + Environment.ProcessId + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(state, JsonOptions));
            File.Move(tmp, StatePath, true);
        }
        catch
        {
            // 文件桥写入失败不影响主流程
        }
    }

    // ================= ClassIsland 插件静默安装 =================

    private static string PackagedPluginDir => Path.Combine(AppContext.BaseDirectory, "ClassIslandPlugin");

    /// <summary>检测本机是否安装了 ClassIsland，发现后把随安装包分发的插件静默装进它的数据目录。</summary>
    public static void EnsurePluginInstalled(bool force = false)
    {
        var now = DateTime.UtcNow;
        if (!force && _pluginInstallChecked && now - _pluginInstallCheckUtc < TimeSpan.FromMinutes(2))
        {
            return;
        }
        _pluginInstallChecked = true;
        _pluginInstallCheckUtc = now;
        try
        {
            var source = PackagedPluginDir;
            if (!Directory.Exists(source) || !File.Exists(Path.Combine(source, "manifest.yml")))
            {
                return;
            }
            var roots = FindClassIslandDataRoots();
            if (roots.Count == 0) return;

            var running = IsClassIslandRunning(out var processDir);
            if (running && !string.IsNullOrWhiteSpace(processDir))
            {
                var processData = Path.Combine(processDir, "data");
                if (Directory.Exists(processData)) roots.Insert(0, processData);
            }

            foreach (var root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try { InstallIntoRoot(source, root, running); } catch { }
            }
        }
        catch
        {
            // 自动适配失败不打扰用户
        }
    }

    private static void InstallIntoRoot(string source, string root, bool running)
    {
        var pluginsRoot = Path.Combine(root, "Plugins");
        var pluginDir = Path.Combine(pluginsRoot, PluginId);
        var versionFile = Path.Combine(source, "version.txt");
        var version = File.Exists(versionFile) ? File.ReadAllText(versionFile).Trim() : "1.0.0.0";
        var installedVersionFile = Path.Combine(pluginDir, "version.txt");
        if (!running && File.Exists(installedVersionFile) &&
            string.Equals(File.ReadAllText(installedVersionFile).Trim(), version, StringComparison.Ordinal))
        {
            return;
        }

        if (!running)
        {
            Directory.CreateDirectory(pluginsRoot);
            if (Directory.Exists(pluginDir))
            {
                // 保留用户的 .disabled 标记
                var disabled = File.Exists(Path.Combine(pluginDir, ".disabled"));
                Directory.Delete(pluginDir, true);
                Directory.CreateDirectory(pluginDir);
                if (disabled) File.WriteAllText(Path.Combine(pluginDir, ".disabled"), "");
            }
            else
            {
                Directory.CreateDirectory(pluginDir);
            }
            CopyDirectory(source, pluginDir, skipCipx: true);
            return;
        }

        // ClassIsland 正在运行：把 .cipx 放进缓存包目录，下次启动时由 PluginService 自动解压安装（不锁 DLL，全程静默）。
        var pkgDir = Path.Combine(root, "Cache", "PluginPackages");
        Directory.CreateDirectory(pkgDir);
        var targetCipx = Path.Combine(pkgDir, "WindGird.ClassIsland.cipx");
        var existingCipx = Path.Combine(source, "WindGird.ClassIsland.cipx");
        if (File.Exists(existingCipx))
        {
            File.Copy(existingCipx, targetCipx, true);
        }
        else
        {
            if (File.Exists(targetCipx)) File.Delete(targetCipx);
            ZipFile.CreateFromDirectory(source, targetCipx, CompressionLevel.Optimal, includeBaseDirectory: false);
        }
    }

    private static void CopyDirectory(string source, string target, bool skipCipx)
    {
        Directory.CreateDirectory(target);
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(source, file);
            if (skipCipx && rel.EndsWith(".cipx", StringComparison.OrdinalIgnoreCase)) continue;
            var dst = Path.Combine(target, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(dst)!);
            File.Copy(file, dst, true);
        }
    }

    private static List<string> FindClassIslandDataRoots()
    {
        var roots = new List<string>();
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        void AddIfLooksLikeDataRoot(string? dir)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return;
            // 只接受带 ClassIsland 特征文件的目录，避免误复制到普通目录。
            if (File.Exists(Path.Combine(dir, "Settings.json")) ||
                Directory.Exists(Path.Combine(dir, "Plugins")) ||
                Directory.Exists(Path.Combine(dir, "Cache")) ||
                Directory.Exists(Path.Combine(dir, "Themes")))
            {
                roots.Add(dir);
            }
        }

        AddIfLooksLikeDataRoot(Path.Combine(appData, "ClassIsland", "Data"));
        AddIfLooksLikeDataRoot(Path.Combine(local, "ClassIsland", "Data"));
        AddIfLooksLikeDataRoot(Path.Combine(appData, "ClassIsland"));

        // 便携版/绿色版：ClassIsland.exe 同级的 data 目录，或 exe 就是数据根。
        try
        {
            foreach (var p in Process.GetProcessesByName("ClassIsland"))
            {
                try
                {
                    var exe = p.MainModule?.FileName;
                    if (string.IsNullOrWhiteSpace(exe)) continue;
                    var dir = Path.GetDirectoryName(exe);
                    if (dir is null) continue;
                    AddIfLooksLikeDataRoot(Path.Combine(dir, "data"));
                    AddIfLooksLikeDataRoot(dir);
                }
                finally { p.Dispose(); }
            }
        }
        catch { }

        // 常见安装位置（安装版但还没运行过 ClassIsland 时，数据目录可能尚未生成）。
        var fallback = Path.Combine(appData, "ClassIsland", "Data");
        if (roots.Count == 0 && Directory.Exists(Path.Combine(appData, "ClassIsland")))
        {
            roots.Add(fallback);
        }
        return roots;
    }

    private static bool IsClassIslandRunning(out string? processDir)
    {
        processDir = null;
        try
        {
            var list = Process.GetProcessesByName("ClassIsland");
            if (list.Length == 0) return false;
            foreach (var p in list)
            {
                try
                {
                    var exe = p.MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(exe))
                    {
                        processDir = Path.GetDirectoryName(exe);
                        break;
                    }
                }
                finally { p.Dispose(); }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }
}
