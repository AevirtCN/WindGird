using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using WindGird.UI.Services;

namespace WindGird.UI.Services.Recording;

/// <summary>
/// V1.5.0 OneSync 防护录像：
///   · 用户开启后，每 0.5 秒抓取一次「整个屏幕」与「当前前台程序窗口」两路画面，只在内存中保留最近 10 秒环形缓冲；
///   · 期间监测到危险操作（危险操作验证、恶意下载/实时间隔隔离等）时，才把环形缓冲落盘为 MJPEG AVI，
///     避免平时一直写盘拖慢 HDD；
///   · 每一帧右下角烧录不可关闭水印「WindGird | 防护录像 / Powered By OneSync」，
///     左下角实时叠加程序当时的动作、修改了什么、访问了什么；同时写同名 JSON 事件时间线。
/// </summary>
public static class ProtectionRecorder
{
    private const int Fps = 2;
    private const int RingSeconds = 10;
    private const int MaxWidth = 960;

    private sealed record Activity(DateTime Time, string Kind, string Detail);
    private sealed class Frame
    {
        public DateTime Time { get; init; }
        public string AppName { get; init; } = string.Empty;
        public string AppTitle { get; init; } = string.Empty;
        public byte[]? FullJpeg { get; init; }
        public byte[]? AppJpeg { get; init; }
        public int FullW { get; init; }
        public int FullH { get; init; }
        public int AppW { get; init; }
        public int AppH { get; init; }
        public string OverlayLines { get; init; } = string.Empty;
    }

    private static readonly object RingGate = new();
    private static readonly Queue<Frame> FullRing = new();
    private static readonly Queue<Frame> AppRing = new();
    private static readonly ConcurrentQueue<Activity> Activities = new();
    private static CancellationTokenSource? _cts;
    private static Task? _loop;
    private static long _lastRiskyTick = -100000;
    private static long _lastSavedRiskyTick = -100000;
    private static long _lastActivityTrim = Environment.TickCount64;
    private static string _lastForeground = string.Empty;
    private static string _status = "未开启";

    public static bool IsRunning => _loop is not null;
    public static string StatusText => _status;
    public static string RecordingDirectory => Path.Combine(AppSettings.DataDirectory, "Recordings");
    public static string LastClipPath { get; private set; } = string.Empty;
    public static int SavedClips { get; private set; }

    public static void Start()
    {
        if (!AppSettings.Current.ProtectionRecordingEnabled || IsRunning) return;
        if (!OperatingSystem.IsWindows()) return;
        try { Directory.CreateDirectory(RecordingDirectory); } catch { }
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => LoopAsync(_cts.Token));
        _status = "防护录像待命中（内存中保留最近 10 秒，检测到风险才落盘）";
        AuditLog.Write("onesync", "recording-start", true, $"fps={Fps} ring={RingSeconds}s dir={RecordingDirectory}");
    }

    public static void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        _cts?.Dispose();
        _cts = null;
        _loop = null;
        lock (RingGate) { FullRing.Clear(); AppRing.Clear(); }
        _status = "已停止";
    }

    /// <summary>记录一条实时动作，烧录进录像左下角并写入事件时间线。</summary>
    public static void Report(string kind, string detail)
    {
        if (!AppSettings.Current.ProtectionRecordingEnabled) return;
        var text = string.IsNullOrWhiteSpace(detail) ? "" : detail.Length > 90 ? detail[..90] + "…" : detail;
        Activities.Enqueue(new Activity(DateTime.Now, kind, text));
        while (Activities.Count > 80 && Activities.TryDequeue(out _)) { }
    }

    /// <summary>标记风险事件：将最近 10 秒的全屏/程序录像立即落盘（同一风险 4 秒内只存一次）。</summary>
    public static void MarkRisky(string kind, string detail)
    {
        Report(kind, detail);
        var now = Environment.TickCount64;
        if (now - _lastRiskyTick < 4000) return;
        _lastRiskyTick = now;
        if (!IsRunning) return;
        _ = Task.Run(() => SaveClipIfNeeded(now));
    }

    private static async Task LoopAsync(CancellationToken ct)
    {
        var lastForegroundChange = string.Empty;
        while (!ct.IsCancellationRequested)
        {
            var started = Environment.TickCount64;
            try
            {
                if (!AppSettings.Current.ProtectionRecordingEnabled)
                {
                    _status = "已关闭（用户未开启）";
                    await Task.Delay(2000, ct).ConfigureAwait(false);
                    continue;
                }

                var foreground = GetForegroundWindow();
                var (appName, appTitle) = DescribeWindow(foreground);
                var key = appName + "|" + appTitle;
                if (key != lastForegroundChange)
                {
                    lastForegroundChange = key;
                    if (!string.IsNullOrWhiteSpace(appName))
                    {
                        Report("运行", $"{appName} · {appTitle}");
                    }
                }

                var screen = GetVirtualScreenRect();
                var fullJpeg = CaptureRegion(screen, MaxWidth);
                byte[]? appJpeg = null;
                var appRect = Rectangle.Empty;
                if (foreground != IntPtr.Zero && GetWindowRect(foreground, out var wr))
                {
                    var r = Rectangle.FromLTRB(wr.Left, wr.Top, wr.Right, wr.Bottom);
                    // 最大化/全屏程序也要单独录一路，不能因为和屏幕一样大就跳过程序通道。
                    if (r.Width >= 120 && r.Height >= 80 && r.Width <= 8192 && r.Height <= 4608 &&
                        r.Width <= screen.Width + 32 && r.Height <= screen.Height + 32)
                    {
                        appRect = r;
                        appJpeg = CaptureRegion(r, 760);
                    }
                }

                if (fullJpeg is not null)
                {
                    var frame = new Frame
                    {
                        Time = DateTime.Now,
                        AppName = appName,
                        AppTitle = appTitle,
                        FullJpeg = fullJpeg,
                        AppJpeg = appJpeg,
                        FullW = Math.Min(screen.Width, MaxWidth),
                        FullH = (int)Math.Round(screen.Height * (double)Math.Min(screen.Width, MaxWidth) / Math.Max(1, screen.Width)),
                        AppW = appRect.Width > 0 ? Math.Min(appRect.Width, 760) : 0,
                        AppH = appRect.Width > 0 ? (int)Math.Round(appRect.Height * (double)Math.Min(appRect.Width, 760) / appRect.Width) : 0,
                        OverlayLines = BuildOverlay(nameof(fullJpeg))
                    };
                    // 重新抓取时把当前最近动作画进画面（此时画面已带水印）。
                    var maxFrames = RingSeconds * Fps;
                    lock (RingGate)
                    {
                        FullRing.Enqueue(frame);
                        while (FullRing.Count > maxFrames) FullRing.Dequeue();
                    }
                    if (appJpeg is not null)
                    {
                        lock (RingGate)
                        {
                            AppRing.Enqueue(frame);
                            while (AppRing.Count > maxFrames) AppRing.Dequeue();
                        }
                    }

                    var sinceRisky = Environment.TickCount64 - _lastRiskyTick;
                    if (sinceRisky <= RingSeconds * 1000)
                    {
                        await SaveClipIfNeeded(Environment.TickCount64).ConfigureAwait(false);
                    }
                }

                _status = $"防护录像运行中 · 环形缓冲 {RingSeconds} 秒 · 已保存 {SavedClips} 段";
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                _status = "录像异常：" + ex.Message;
                try { await Task.Delay(1500, ct).ConfigureAwait(false); } catch { return; }
            }

            var elapsed = Environment.TickCount64 - started;
            var wait = Math.Max(0, 1000 / Fps - (int)elapsed);
            try { await Task.Delay(wait, ct).ConfigureAwait(false); } catch { return; }
        }
    }

    private static async Task SaveClipIfNeeded(long nowTick)
    {
        if (nowTick - _lastSavedRiskyTick < 4000) return;
        _lastSavedRiskyTick = nowTick;
        List<Frame> full;
        List<Frame> app;
        lock (RingGate)
        {
            full = FullRing.ToList();
            app = AppRing.ToList();
        }
        if (full.Count == 0) return;
        try
        {
            Directory.CreateDirectory(RecordingDirectory);
            var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            var fullPath = Path.Combine(RecordingDirectory, $"fullscreen-{stamp}.avi");
            var appPath = Path.Combine(RecordingDirectory, $"program-{stamp}.avi");
            var metaPath = Path.Combine(RecordingDirectory, $"recording-{stamp}.json");

            var fullFrames = full.Where(f => f.FullJpeg is { Length: > 0 }).Select(f => (f.Time, f.FullJpeg!)).ToList();
            if (fullFrames.Count >= 2)
            {
                MjpegAviWriter.Write(fullPath, full[^1].FullW, full[^1].FullH, Fps, fullFrames);
                LastClipPath = fullPath;
            }
            var appFrames = app.Where(f => f.AppJpeg is { Length: > 0 }).Select(f => (f.Time, f.AppJpeg!)).ToList();
            if (appFrames.Count >= 2)
            {
                MjpegAviWriter.Write(appPath, app[^1].AppW, app[^1].AppH, Fps, appFrames);
            }

            var events = Activities.Where(a => a.Time >= full[0].Time.AddSeconds(-1)).ToList();
            var meta = new
            {
                createdAt = DateTime.Now,
                watermark = "WindGird | 防护录像 / Powered By OneSync",
                fullscreen = File.Exists(fullPath) ? Path.GetFileName(fullPath) : "",
                program = File.Exists(appPath) ? Path.GetFileName(appPath) : "",
                programName = full[^1].AppName,
                programTitle = full[^1].AppTitle,
                seconds = RingSeconds,
                events = events.Select(e => new { time = e.Time.ToString("HH:mm:ss.fff"), action = e.Kind, detail = e.Detail })
            };
            await File.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(meta, new JsonSerializerOptions
            {
                WriteIndented = true,
                Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            })).ConfigureAwait(false);

            SavedClips++;
            AuditLog.Write("onesync", "recording-saved", true, $"clip={Path.GetFileName(fullPath)} frames={fullFrames.Count} events={events.Count}");
        }
        catch (Exception ex)
        {
            AuditLog.Write("onesync", "recording-save", false, ex.Message);
        }
    }

    private static string BuildOverlay(string _)
    {
        var lines = Activities.Reverse().Take(5).Reverse()
            .Select(a => $"[{a.Time:HH:mm:ss}] {a.Kind} {a.Detail}")
            .ToList();
        return string.Join("\n", lines);
    }

    private static byte[]? CaptureRegion(Rectangle region, int maxWidth)
    {
        if (region.Width <= 0 || region.Height <= 0) return null;
        IntPtr hdcScreen = IntPtr.Zero, hdcMem = IntPtr.Zero, hBitmap = IntPtr.Zero, hOld = IntPtr.Zero;
        try
        {
            hdcScreen = GetDC(IntPtr.Zero);
            hdcMem = CreateCompatibleDC(hdcScreen);
            hBitmap = CreateCompatibleBitmap(hdcScreen, region.Width, region.Height);
            hOld = SelectObject(hdcMem, hBitmap);
            BitBlt(hdcMem, 0, 0, region.Width, region.Height, hdcScreen, region.Left, region.Top, SRCCOPY | CAPTUREBLT);

            using var raw = Image.FromHbitmap(hBitmap);
            var scale = Math.Min(1.0, maxWidth / (double)raw.Width);
            var outW = Math.Max(2, (int)Math.Round(raw.Width * scale));
            var outH = Math.Max(2, (int)Math.Round(raw.Height * scale));
            using var bmp = new Bitmap(outW, outH, PixelFormat.Format24bppRgb);
            using (var g = Graphics.FromImage(bmp))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBilinear;
                g.DrawImage(raw, 0, 0, outW, outH);
                DrawWatermarkAndActions(g, outW, outH);
            }
            using var ms = new MemoryStream();
            var codec = GetEncoder(ImageFormat.Jpeg);
            var ep = new EncoderParameters(1);
            ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 62L);
            bmp.Save(ms, codec, ep);
            return ms.ToArray();
        }
        catch
        {
            return null;
        }
        finally
        {
            if (hOld != IntPtr.Zero) SelectObject(hdcMem, hOld);
            if (hBitmap != IntPtr.Zero) DeleteObject(hBitmap);
            if (hdcMem != IntPtr.Zero) DeleteDC(hdcMem);
            if (hdcScreen != IntPtr.Zero) ReleaseDC(IntPtr.Zero, hdcScreen);
        }
    }

    private static void DrawWatermarkAndActions(Graphics g, int w, int h)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        // 右下角水印（不可关闭）：WindGird [Logo] | 防护录像 / Powered By [Logo] OneSync
        using var wmFont = new Font("Microsoft YaHei UI", Math.Max(10f, w / 68f), FontStyle.Bold, GraphicsUnit.Pixel);
        using var smallFont = new Font("Segoe UI", Math.Max(9f, w / 82f), FontStyle.Regular, GraphicsUnit.Pixel);
        var text1 = "WindGird  ◆  |  防护录像";
        var text2 = "Powered By:  ◇ OneSync";
        var s1 = g.MeasureString(text1, wmFont);
        var s2 = g.MeasureString(text2, smallFont);
        var boxW = (int)Math.Max(s1.Width, s2.Width) + 28;
        var boxH = (int)(s1.Height + s2.Height) + 18;
        var box = new Rectangle(w - boxW - 12, h - boxH - 12, boxW, boxH);
        using (var bg = new SolidBrush(Color.FromArgb(155, 12, 18, 30)))
        using (var path = RoundedRect(box, 10))
            g.FillPath(bg, path);
        using (var white = new SolidBrush(Color.FromArgb(245, 255, 255, 255)))
        using (var accent = new SolidBrush(Color.FromArgb(210, 170, 220, 255)))
        {
            g.DrawString(text1, wmFont, white, box.X + 14, box.Y + 6);
            g.DrawString(text2, smallFont, accent, box.X + 14, box.Y + 8 + s1.Height);
        }

        // 左下角实时动作：程序运行 / 修改文件 / 访问网络 / 拦截原因
        var lines = BuildOverlay("").Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(4).ToArray();
        if (lines.Length > 0)
        {
            using var actFont = new Font("Microsoft YaHei UI", Math.Max(9.5f, w / 76f), FontStyle.Regular, GraphicsUnit.Pixel);
            var lineHeight = (int)g.MeasureString("测Ag", actFont).Height + 2;
            var maxW = lines.Max(l => g.MeasureString(l, actFont).Width);
            var abox = new Rectangle(12, h - lines.Length * lineHeight - 22, (int)Math.Min(w * 0.62, maxW + 24), lines.Length * lineHeight + 14);
            using (var bg = new SolidBrush(Color.FromArgb(135, 8, 14, 26)))
            using (var path = RoundedRect(abox, 8))
                g.FillPath(bg, path);
            using var brush = new SolidBrush(Color.FromArgb(235, 240, 247, 255));
            for (var i = 0; i < lines.Length; i++)
            {
                g.DrawString(lines[i], actFont, brush, abox.X + 10, abox.Y + 6 + i * lineHeight);
            }
        }
    }

    private static GraphicsPath RoundedRect(Rectangle b, int r)
    {
        var p = new GraphicsPath();
        r = Math.Min(r, Math.Min(b.Width, b.Height) / 2);
        p.AddArc(b.X, b.Y, r * 2, r * 2, 180, 90);
        p.AddArc(b.Right - r * 2, b.Y, r * 2, r * 2, 270, 90);
        p.AddArc(b.Right - r * 2, b.Bottom - r * 2, r * 2, r * 2, 0, 90);
        p.AddArc(b.X, b.Bottom - r * 2, r * 2, r * 2, 90, 90);
        p.CloseFigure();
        return p;
    }

    private static ImageCodecInfo GetEncoder(ImageFormat format)
        => ImageCodecInfo.GetImageDecoders().FirstOrDefault(c => c.FormatID == format.Guid)
           ?? ImageCodecInfo.GetImageDecoders().First();

    private static (string name, string title) DescribeWindow(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return ("", "");
        try
        {
            var sb = new StringBuilder(256);
            GetWindowText(hwnd, sb, sb.Capacity);
            GetWindowThreadProcessId(hwnd, out var pid);
            var name = "";
            try { name = Process.GetProcessById((int)pid).ProcessName + ".exe"; } catch { }
            return (name, sb.ToString());
        }
        catch { return ("", ""); }
    }

    private static Rectangle GetVirtualScreenRect()
    {
        try
        {
            return new Rectangle(GetSystemMetrics(76), GetSystemMetrics(77), Math.Max(1, GetSystemMetrics(78)), Math.Max(1, GetSystemMetrics(79)));
        }
        catch { return new Rectangle(0, 0, 1920, 1080); }
    }

    private const int SRCCOPY = 0x00CC0020;
    private const int CAPTUREBLT = 0x40000000;

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int Left, Top, Right, Bottom; }

    [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);
    [DllImport("gdi32.dll")] private static extern IntPtr CreateCompatibleDC(IntPtr hdc);
    [DllImport("gdi32.dll")] private static extern IntPtr CreateCompatibleBitmap(IntPtr hdc, int nWidth, int nHeight);
    [DllImport("gdi32.dll")] private static extern IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(IntPtr hObject);
    [DllImport("gdi32.dll")] private static extern bool DeleteDC(IntPtr hdc);
    [DllImport("gdi32.dll")] private static extern bool BitBlt(IntPtr hdcDest, int nXDest, int nYDest, int nWidth, int nHeight, IntPtr hdcSrc, int nXSrc, int nYSrc, int dwRop);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int nIndex);
}
