using System.Runtime.InteropServices;

namespace WindGird.UI.Services;

/// <summary>
/// 检测 ClassIsland 顶部小组件栏的位置。
/// WindGird 不接管、不隐藏、不修改 ClassIsland，只在自己的流体云显示时自动下移到 ClassIsland 顶栏下方避让，
/// 避免两个顶部悬浮层重叠挤在一起。每 1.5 秒缓存一次检测结果，找不到 ClassIsland 时返回 null。
/// </summary>
public static class ClassIslandOverlayDetector
{
    private const int CheckIntervalMs = 1500;

    private static long _lastCheckTick = -CheckIntervalMs;
    private static RectInfo? _cached;

    public readonly record struct RectInfo(int Left, int Top, int Right, int Bottom);

    public static RectInfo? GetTopBarRect()
    {
        var now = Environment.TickCount64;
        if (now - _lastCheckTick < CheckIntervalMs)
        {
            return _cached;
        }
        _lastCheckTick = now;
        _cached = Detect();
        return _cached;
    }


    /// <summary>
    /// 清理 V1.4.0 自动装进 ClassIsland 的联动插件（windgird.classisland）与遗留文件桥，
    /// 防止旧插件在升级后继续接管提醒或隐藏 ClassIsland 主窗口。
    /// </summary>
    public static void CleanupLegacyPlugin()
    {
        try
        {
            // 先通知仍在运行的旧插件：取消提醒并恢复被它隐藏的 ClassIsland 主窗口，稍等它轮询处理后再删文件。
            try
            {
                var bridge = Path.Combine(AppSettings.DataDirectory, "classisland-bridge");
                Directory.CreateDirectory(bridge);
                var state = System.Text.Json.JsonSerializer.Serialize(new
                {
                    seq = 999999999L,
                    active = false,
                    mode = "hide_ci",
                    eventName = "",
                    content = "",
                    kind = "info",
                    sticky = false,
                    timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
                });
                File.WriteAllText(Path.Combine(bridge, "state.json"), state);
                Thread.Sleep(900);
            }
            catch { }

            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var roots = new List<string>
            {
                Path.Combine(appData, "ClassIsland", "Data"),
                Path.Combine(local, "ClassIsland", "Data"),
                Path.Combine(appData, "ClassIsland")
            };
            try
            {
                foreach (var p in System.Diagnostics.Process.GetProcessesByName("ClassIsland"))
                {
                    try
                    {
                        var exe = p.MainModule?.FileName;
                        if (!string.IsNullOrWhiteSpace(exe))
                        {
                            var dir = Path.GetDirectoryName(exe);
                            if (dir is not null)
                            {
                                roots.Add(Path.Combine(dir, "data"));
                                roots.Add(dir);
                            }
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }

            foreach (var root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
                try
                {
                    var pluginDir = Path.Combine(root, "Plugins", "windgird.classisland");
                    if (Directory.Exists(pluginDir)) Directory.Delete(pluginDir, true);
                }
                catch { }
                try
                {
                    var pkgDir = Path.Combine(root, "Cache", "PluginPackages");
                    if (Directory.Exists(pkgDir))
                    {
                        foreach (var f in Directory.EnumerateFiles(pkgDir, "*WindGird.ClassIsland*"))
                        {
                            try { File.Delete(f); } catch { }
                        }
                    }
                }
                catch { }
            }

            try
            {
                var bridge = Path.Combine(AppSettings.DataDirectory, "classisland-bridge");
                if (Directory.Exists(bridge)) Directory.Delete(bridge, true);
            }
            catch { }
        }
        catch { }
    }

    private static RectInfo? Detect()
    {
        try
        {
            RectInfo? best = null;
            foreach (var p in System.Diagnostics.Process.GetProcessesByName("ClassIsland"))
            {
                try
                {
                    var hwnd = p.MainWindowHandle;
                    if (hwnd == IntPtr.Zero || !IsWindowVisible(hwnd) || IsIconic(hwnd)) continue;
                    if (!GetWindowRect(hwnd, out var r)) continue;
                    var w = r.Right - r.Left;
                    var h = r.Bottom - r.Top;
                    if (w < 120 || h < 18 || h > 260) continue;

                    // 只把靠近屏幕顶部、位于上半屏的 ClassIsland 主栏当作避让对象；设置窗口等大窗口忽略。
                    var screenTop = GetSystemMetrics(76); // SM_YVIRTUALSCREEN
                    var screenHeight = GetSystemMetrics(77); // SM_CYVIRTUALSCREEN
                    if (screenHeight <= 0) screenHeight = 1080;
                    if (r.Top - screenTop > 180 || r.Bottom - screenTop > screenHeight / 2) continue;

                    if (best is null || r.Bottom > best.Value.Bottom)
                    {
                        best = new RectInfo(r.Left, r.Top, r.Right, r.Bottom);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }
            return best;
        }
        catch
        {
            return null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);
}
