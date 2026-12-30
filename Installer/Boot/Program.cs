using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace WindGird.Boot;

/// <summary>
/// WindGird Plus 单文件引导器。
///
/// 一个 exe 里放着：7-Zip 解包器 + 整个安装器目录（含 .NET 运行时与主程序载荷）。
/// 双击后本程序把安装器解到本地临时目录，再启动真正的安装向导，自己随即退出。
/// 目标机不需要预装 .NET、Windows App SDK 或 7-Zip。
/// </summary>
internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        // 给打包脚本 / 排查用：只校验内嵌载荷完好，不解包、不启动安装器
        if (args.Any(a => a.Equals("--verify", StringComparison.OrdinalIgnoreCase)))
        {
            return Verify();
        }

        var silent = args.Any(a => a.Equals("--silent", StringComparison.OrdinalIgnoreCase));
        // --silent 由 Boot 自己消费，其余参数（--dir / --launch 等）原样透传给安装向导。
        var forward = args.Where(a => !a.Equals("--silent", StringComparison.OrdinalIgnoreCase)).ToArray();
        var form = new BootForm(silent: silent, forwardArgs: forward);
        Application.Run(form);
        return form.ExitCode;
    }

    private static int Verify()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            using var payload = asm.GetManifestResourceStream("boot.setup.7z")
                ?? throw new InvalidOperationException("安装包缺少内嵌载荷 boot.setup.7z");
            Console.WriteLine($"内嵌载荷：{payload.Length / 1024d / 1024d:F1} MB");
            Console.WriteLine($"内嵌资源：{string.Join(", ", asm.GetManifestResourceNames())}");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("校验失败：" + ex.Message);
            return 1;
        }
    }
}

/// <summary>自绘的引导窗口：浅色卡片 + 圆角 + 渐变进度条 + 淡入。</summary>
internal sealed class BootForm : Form
{
    private const string PayloadName = "boot.setup.7z";

#if DEV_EDITION
    private const string EditionTitle = "WindGird For Development";
    private const string EditionSubTitle = "For Development · 1.5.0 Beta · 内核驱动 + 测试签名";
#else
    private const string EditionTitle = "WindGird Plus";
    private const string EditionSubTitle = "安装程序 1.5.0 Beta";
#endif

    private readonly bool _silent;
    private readonly string[] _forwardArgs;

    public int ExitCode { get; private set; }

    private readonly System.Windows.Forms.Timer _anim = new() { Interval = 16 };
    private readonly System.Windows.Forms.Timer _fade = new() { Interval = 16 };

    private Image? _logo;
    private double _progress;          // 0..1，真实进度
    private double _shown;             // 0..1，平滑后的显示进度
    private string _status = "正在准备…";
    private string _detail = string.Empty;
    private bool _failed;

    public BootForm(bool silent, string[]? forwardArgs = null)
    {
        _silent = silent;
        _forwardArgs = forwardArgs ?? Array.Empty<string>();

        Text = EditionTitle + " 安装程序";
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(520, 296);
        BackColor = Color.FromArgb(246, 248, 252);
        DoubleBuffered = true;
        ShowInTaskbar = !silent;
        Opacity = 0;

        // 任务栏与 Alt-Tab 图标：从内嵌的 WindGird.ico 加载，避免显示默认的 WPF/WinForms 占位图标。
        try
        {
            using var iconStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("boot.logo.ico");
            if (iconStream is not null)
            {
                Icon = new Icon(iconStream);
            }
        }
        catch
        {
            // 图标失败不影响安装
        }

        try
        {
            using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("boot.logo.png");
            if (s is not null)
            {
                _logo = Image.FromStream(s);
            }
        }
        catch
        {
            // Logo 缺失不影响安装
        }

        ApplyRoundedRegion();

        _fade.Tick += (_, _) =>
        {
            Opacity = Math.Min(1, Opacity + 0.08);
            if (Opacity >= 1)
            {
                _fade.Stop();
            }
        };

        _anim.Tick += (_, _) =>
        {
            if (_shown < _progress)
            {
                _shown = Math.Min(_progress, _shown + Math.Max(0.004, (_progress - _shown) * 0.18));
                Invalidate();
            }
            else if (_shown > _progress)
            {
                _shown = _progress;
                Invalidate();
            }
        };

        Shown += (_, _) =>
        {
            if (_silent)
            {
                Hide();
                _ = Task.Run(RunAsync);
                return;
            }

            _fade.Start();
            _anim.Start();
            _ = Task.Run(RunAsync);
        };
    }

    private void ApplyRoundedRegion()
    {
        const int r = 14;
        using var path = new GraphicsPath();
        path.AddArc(0, 0, r * 2, r * 2, 180, 90);
        path.AddArc(ClientSize.Width - r * 2, 0, r * 2, r * 2, 270, 90);
        path.AddArc(ClientSize.Width - r * 2, ClientSize.Height - r * 2, r * 2, r * 2, 0, 90);
        path.AddArc(0, ClientSize.Height - r * 2, r * 2, r * 2, 90, 90);
        path.CloseFigure();
        Region = new Region(path);
    }

    // 拖动窗体（无边框窗口）
    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button == MouseButtons.Left)
        {
            ReleaseCapture();
            SendMessage(Handle, 0xA1, (IntPtr)0x2, IntPtr.Zero);
        }
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        var w = ClientSize.Width;
        var h = ClientSize.Height;

        // 卡片底 + 细边框
        using (var card = new SolidBrush(Color.FromArgb(255, 255, 255)))
        {
            g.FillRectangle(card, 0, 0, w, h);
        }

        // 顶部品牌渐变条
        using (var top = new LinearGradientBrush(new Rectangle(0, 0, w, 4), Color.FromArgb(43, 108, 246), Color.FromArgb(94, 176, 255), LinearGradientMode.Horizontal))
        {
            g.FillRectangle(top, 0, 0, w, 4);
        }

        // Logo
        var logoRect = new Rectangle(32, 34, 48, 48);
        if (_logo is not null)
        {
            g.DrawImage(_logo, logoRect);
        }
        else
        {
            using var b = new SolidBrush(Color.FromArgb(43, 108, 246));
            g.FillEllipse(b, logoRect);
        }

        using var titleFont = new Font("Microsoft YaHei UI", 17f, FontStyle.Bold);
        using var subFont = new Font("Microsoft YaHei UI", 9f, FontStyle.Regular);
        using var statusFont = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Regular);
        using var pctFont = new Font("Consolas", 9.5f, FontStyle.Regular);

        using (var dark = new SolidBrush(Color.FromArgb(26, 29, 36)))
        {
            g.DrawString(EditionTitle, titleFont, dark, 92, 32);
        }

        using (var grey = new SolidBrush(Color.FromArgb(122, 130, 145)))
        {
            g.DrawString(EditionSubTitle, subFont, grey, 94, 62);
        }

        // 状态行
        using (var mid = new SolidBrush(_failed ? Color.FromArgb(200, 46, 46) : Color.FromArgb(58, 65, 82)))
        {
            g.DrawString(_status, statusFont, mid, 33, 128);
        }

        if (!string.IsNullOrEmpty(_detail))
        {
            using var soft = new SolidBrush(Color.FromArgb(140, 148, 163));
            g.DrawString(_detail, subFont, soft, 33, 154);
        }

        // 进度条
        var barX = 33;
        var barY = 214;
        var barW = w - 66;
        const int barH = 8;

        using (var track = new GraphicsPath())
        {
            track.AddArc(barX, barY, barH, barH, 90, 180);
            track.AddArc(barX + barW - barH, barY, barH, barH, 270, 180);
            track.CloseFigure();
            using var trackBrush = new SolidBrush(Color.FromArgb(232, 237, 246));
            g.FillPath(trackBrush, track);
        }

        var fillW = (int)Math.Round(barW * Clamp(_shown, 0, 1));
        if (fillW > barH)
        {
            var fillRect = new Rectangle(barX, barY, fillW, barH);
            using var fill = new LinearGradientBrush(
                new Rectangle(barX, barY, Math.Max(fillW, barH + 1), barH),
                _failed ? Color.FromArgb(214, 69, 69) : Color.FromArgb(43, 108, 246),
                _failed ? Color.FromArgb(238, 120, 120) : Color.FromArgb(94, 176, 255),
                LinearGradientMode.Horizontal);
            using var fillPath = new GraphicsPath();
            fillPath.AddArc(fillRect.X, fillRect.Y, barH, barH, 90, 180);
            fillPath.AddArc(fillRect.Right - barH, fillRect.Y, barH, barH, 270, 180);
            fillPath.CloseFigure();
            g.FillPath(fill, fillPath);
        }

        var pct = (int)Math.Round(_shown * 100);
        using (var grey = new SolidBrush(Color.FromArgb(122, 130, 145)))
        {
            var text = $"{pct}%";
            var size = g.MeasureString(text, pctFont);
            g.DrawString(text, pctFont, grey, w - 33 - size.Width, barY + 18);
        }

        using (var hintFont = new Font("Microsoft YaHei UI", 8.5f))
        using (var hint = new SolidBrush(Color.FromArgb(160, 168, 182)))
        {
            g.DrawString("首次运行会把安装向导解压到本地临时目录，请稍候", hintFont, hint, 33, barY + 18);
        }
    }

    private void Post(Action action)
    {
        if (IsDisposed)
        {
            return;
        }

        BeginInvoke(action);
    }

    private void SetStatus(string status, double progress, string? detail = null)
    {
        Post(() =>
        {
            _status = status;
            _progress = Clamp(progress, 0, 1);
            if (detail is not null)
            {
                _detail = detail;
            }

            Invalidate();
        });
    }

    private async Task RunAsync()
    {
        string? workDir = null;
        try
        {
            SetStatus("正在释放安装核心…", 0.005, "仅首次运行需要，不会修改系统");

            workDir = Path.Combine(Path.GetTempPath(), "WindGirdSetup", "payload");
            if (Directory.Exists(workDir))
            {
                TryDelete(workDir);
            }

            Directory.CreateDirectory(workDir);

            var rootDir = Path.GetDirectoryName(workDir)!;
            var sevenZip = ExtractSevenZip(rootDir);

            var uiClock = Stopwatch.StartNew();
            long lastCopyTick = -1000;
            var archive = ExtractPayload(rootDir, copied =>
            {
                var tick = uiClock.ElapsedMilliseconds;
                if (tick - lastCopyTick < 70 && copied < 1)
                {
                    return;
                }

                lastCopyTick = tick;
                SetStatus("正在释放安装核心…", 0.005 + copied * 0.035,
                    $"已写入 {copied * 100:0}% · 正在准备解压");
            });

            SetStatus("正在解包安装文件…", 0.045, "正在读取压缩包目录…");

            var clock = Stopwatch.StartNew();
            var samples = new List<(double T, double F)>();
            long lastUiTick = -1000;
            var lastPct = 0d;

            var ok = await Task.Run(() => Decompress(sevenZip, archive, workDir, (fraction, doneBytes, totalBytes) =>
            {
                fraction = Clamp(fraction, 0, 1);
                var t = clock.Elapsed.TotalSeconds;
                samples.Add((t, fraction));
                if (samples.Count > 2)
                {
                    var cutoff = t - 4.5;
                    while (samples.Count > 2 && samples[0].T < cutoff)
                    {
                        samples.RemoveAt(0);
                    }
                }

                var tick = uiClock.ElapsedMilliseconds;
                if (tick - lastUiTick < 85 && fraction < 1 && fraction - lastPct < 0.004)
                {
                    return;
                }

                lastUiTick = tick;
                lastPct = fraction;

                var eta = EstimateEta(samples, fraction, t);
                string detail;
                if (fraction >= 0.999)
                {
                    detail = "解压完成";
                }
                else if (totalBytes > 0)
                {
                    detail = $"已解压 {doneBytes / 1024d / 1024d:0.0} / {totalBytes / 1024d / 1024d:0.0} MB · {FormatEta(eta)}";
                }
                else
                {
                    detail = FormatEta(eta);
                }

                SetStatus("正在解包安装文件…", 0.045 + fraction * 0.93, detail);
            }));

            if (!ok)
            {
                throw new InvalidOperationException("解包失败，安装包可能已损坏。");
            }

            SetStatus("正在启动安装向导…", 0.99, "马上就好");

            // 可选：主程序载荷的再解包交给安装向导自己做

            // 解包后目录结构：app\（主程序）cert\（根证书）installer\（安装向导本体，里面不含载荷）
            var setupExe = Path.Combine(workDir, "installer", "WindGirdSetup.exe");
            var setupDll = Path.Combine(workDir, "installer", "WindGirdSetup.dll");
            if (!File.Exists(setupExe) || !File.Exists(setupDll))
            {
                throw new InvalidOperationException("安装包不完整：找不到 installer\\WindGirdSetup.exe 或 WindGirdSetup.dll。");
            }

            SetStatus("正在启动安装向导…", 1.0, "安装文件已就绪");

            var args = $"--payload-dir \"{workDir}\"";
            if (_silent)
            {
                args += " --silent";
            }

            foreach (var extra in _forwardArgs)
            {
                args += " " + QuoteArg(extra);
            }

            if (_silent)
            {
                // OTA / 无人值守：不显示任何界面，等安装向导结束并把退出码带回去。
                using var silentWizard = Process.Start(new ProcessStartInfo(setupExe)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    Arguments = args,
                    WorkingDirectory = Path.GetDirectoryName(setupExe)!
                });
                if (silentWizard is null)
                {
                    throw new InvalidOperationException("无法启动安装向导进程。");
                }

                silentWizard.WaitForExit();
                ExitCode = silentWizard.ExitCode;
                Post(Close);
                return;
            }

            var wizard = Process.Start(new ProcessStartInfo(setupExe)
            {
                UseShellExecute = true,
                Arguments = args,
                WorkingDirectory = Path.GetDirectoryName(setupExe)!
            });
            if (wizard is null)
            {
                throw new InvalidOperationException("无法启动安装向导进程。");
            }

            // 安装向导若在启动阶段就闪退，不要静默关掉引导窗，直接把退出码和日志位置告诉用户。
            if (wizard.WaitForExit(1500) && wizard.ExitCode != 0)
            {
                throw new InvalidOperationException(
                    $"安装向导启动后立即退出（代码 0x{wizard.ExitCode:X8}）。\n日志：{Path.Combine(Path.GetTempPath(), "WindGirdSetup", "setup.log")}");
            }

            Post(Close);
        }
        catch (Exception ex)
        {
            ExitCode = 1;
            Post(() =>
            {
                _failed = true;
                _progress = 1;
                _status = "安装程序启动失败";
                _detail = ex.Message;
                Invalidate();

                if (!_silent)
                {
                    MessageBox.Show(this, "无法启动安装程序：\n\n" + ex.Message, EditionTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                Close();
            });
        }
    }

    private static string QuoteArg(string arg)
    {
        if (string.IsNullOrEmpty(arg))
        {
            return "\"\"";
        }

        return arg.Any(char.IsWhiteSpace) || arg.Contains('"')
            ? "\"" + arg.Replace("\"", "\\\"") + "\""
            : arg;
    }

    private static string ExtractSevenZip(string dir)
    {
        Directory.CreateDirectory(dir);
        WriteResource("boot.7z.exe", Path.Combine(dir, "7z.exe"));
        WriteResource("boot.7z.dll", Path.Combine(dir, "7z.dll"));
        return Path.Combine(dir, "7z.exe");
    }

    private static string ExtractPayload(string dir, Action<double>? progress = null)
    {
        var path = Path.Combine(dir, "setup.7z");
        WriteResource(PayloadName, path, progress);
        return path;
    }

    private static void WriteResource(string name, string path, Action<double>? progress = null)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)
            ?? throw new InvalidOperationException("安装程序缺少内嵌资源：" + name);
        using var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20);
        if (progress is null)
        {
            stream.CopyTo(file);
            return;
        }

        var buffer = new byte[1 << 20];
        var total = stream.Length;
        long done = 0;
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            file.Write(buffer, 0, read);
            done += read;
            progress(total > 0 ? done / (double)total : 0);
        }
    }

    /// <summary>
    /// 解包并汇报真实进度：以“目标目录已写入字节 / 压缩包解压后总字节”为准，每 150ms 采样一次。
    /// 7-Zip 自带的百分比在固实压缩包上跨度很大（可能只有 0% → 60% → 100%），不能直接拿来当进度条。
    /// </summary>
    private static bool Decompress(string sevenZip, string archive, string dest, Action<double, long, long>? progress = null)
    {
        var totalBytes = GetUncompressedSize(sevenZip, archive);
        var psi = new ProcessStartInfo(sevenZip, $"x \"{archive}\" -o\"{dest}\" -y -bso1 -bsp1 -bse1 -mmt=on")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var process = Process.Start(psi);
        if (process is null)
        {
            return false;
        }

        var lastPct = 0d;
        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null)
            {
                return;
            }

            var m = Regex.Match(e.Data, @"(\d{1,3})%");
            if (m.Success && int.TryParse(m.Groups[1].Value, out var pct))
            {
                lastPct = Math.Max(lastPct, pct / 100d);
            }
        };
        process.BeginOutputReadLine();
        var stderrTask = process.StandardError.ReadToEndAsync();

        progress?.Invoke(0, 0, totalBytes);
        while (!process.WaitForExit(150))
        {
            var done = totalBytes > 0 ? MeasureDirectoryBytes(dest) : 0;
            var fraction = totalBytes > 0 ? Math.Min(0.999, done / (double)totalBytes) : lastPct;
            progress?.Invoke(fraction, done, totalBytes);
        }

        process.WaitForExit();
        var stderr = stderrTask.GetAwaiter().GetResult();
        if (process.ExitCode == 0)
        {
            progress?.Invoke(1, totalBytes, totalBytes);
            return true;
        }

        throw new InvalidOperationException(
            $"7-Zip 解压失败（退出码 {process.ExitCode}）：{stderr.Trim()}");
    }

    /// <summary>从 7-Zip 的详细列表里把所有文件的原始大小加起来，得到解压后的总字节数。</summary>
    private static long GetUncompressedSize(string sevenZip, string archive)
    {
        try
        {
            var psi = new ProcessStartInfo(sevenZip, $"l -slt -ba \"{archive}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var process = Process.Start(psi);
            if (process is null)
            {
                return 0;
            }

            var text = process.StandardOutput.ReadToEnd();
            _ = process.StandardError.ReadToEnd();
            if (!process.WaitForExit(10_000) || process.ExitCode != 0)
            {
                return 0;
            }

            long total = 0;
            using var reader = new StringReader(text);
            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                if (line.StartsWith("Size = ", StringComparison.OrdinalIgnoreCase)
                    && long.TryParse(line.Substring(7).Trim(), out var size)
                    && size > 0)
                {
                    total += size;
                }
            }

            return total;
        }
        catch
        {
            return 0;
        }
    }

    private static long MeasureDirectoryBytes(string dir)
    {
        long total = 0;
        try
        {
            if (!Directory.Exists(dir))
            {
                return 0;
            }

            foreach (var file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                try
                {
                    total += new FileInfo(file).Length;
                }
                catch
                {
                    // 正在创建/删除的文件跳过
                }
            }
        }
        catch
        {
            // 目录在遍历时变化，下一次采样再算
        }

        return total;
    }

    /// <summary>用最近几秒的进度速率估算剩余秒数，避免单次跳变导致 ETA 乱跳。</summary>
    private static double? EstimateEta(List<(double T, double F)> samples, double fraction, double elapsed)
    {
        if (fraction >= 0.999)
        {
            return 0;
        }

        if (elapsed < 1.2 || fraction <= 0.01)
        {
            return null;
        }

        double rate;
        if (samples.Count >= 2)
        {
            var first = samples[0];
            var last = samples[samples.Count - 1];
            var dt = Math.Max(0.2, last.T - first.T);
            var df = last.F - first.F;
            rate = df > 0.004 ? df / dt : fraction / Math.Max(0.5, elapsed);
        }
        else
        {
            rate = fraction / Math.Max(0.5, elapsed);
        }

        if (rate <= 1e-5)
        {
            return null;
        }

        var eta = (1 - fraction) / rate;
        if (double.IsNaN(eta) || double.IsInfinity(eta) || eta < 0)
        {
            return null;
        }

        return Math.Min(eta, 2 * 3600);
    }

    private static string FormatEta(double? eta)
    {
        if (eta is null)
        {
            return "正在估算剩余时间…";
        }

        if (eta <= 0.8)
        {
            return "即将完成";
        }

        var seconds = (int)Math.Round(eta.Value);
        if (seconds < 60)
        {
            return $"预计剩余约 {seconds} 秒";
        }

        if (seconds < 3600)
        {
            return $"预计剩余约 {seconds / 60} 分 {seconds % 60:00} 秒";
        }

        return $"预计剩余约 {seconds / 3600} 小时 {(seconds % 3600) / 60} 分";
    }

    private static void TryDelete(string dir)
    {
        try
        {
            Directory.Delete(dir, true);
        }
        catch
        {
            // 目录可能被占用，忽略即可
        }
    }

    private static double Clamp(double value, double min, double max)
    {
        return value < min ? min : (value > max ? max : value);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _anim.Dispose();
            _fade.Dispose();
            _logo?.Dispose();
        }

        base.Dispose(disposing);
    }
}