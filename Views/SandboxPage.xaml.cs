using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using WindGird.UI.Services;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.Security;

namespace WindGird.UI.Views;

public sealed partial class SandboxPage : Page
{
    private const long MaxAnalysisBytes = 64L * 1024 * 1024;

    private string? _selectedPath;
    private CancellationTokenSource? _cts;
    private SandboxResult? _lastResult;
    private VirusFamilyResult? _lastFamily;
    private string? _lastHash;

    public SandboxPage()
    {
        InitializeComponent();
    }

    private void PickFileButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            var path = NativeFileDialog.PickFile(
                hwnd,
                "选择沙箱样本文件",
                "可执行文件与样本 (*.exe;*.dll;*.scr;*.com;*.bat;*.cmd;*.msi;*.sys;*.bin)",
                "*.exe;*.dll;*.scr;*.com;*.bat;*.cmd;*.msi;*.sys;*.bin;*.*");
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            SetSelectedFile(path);
        }
        catch (Exception ex)
        {
            DetailText.Text = "选择文件失败：" + ex.Message;
        }
    }

    private void SetSelectedFile(string path)
    {
        if (!File.Exists(path))
        {
            DetailText.Text = "选择的文件不存在或已被移动：" + path;
            return;
        }

        _selectedPath = path;
        _lastResult = null;
        _lastFamily = null;
        _lastHash = null;
        FilePathText.Text = path;
        RunButton.IsEnabled = true;
        ExportButton.IsEnabled = false;
        TrustButton.IsEnabled = false;
        VerdictText.Text = "等待运行…";
        MetaText.Text = "—";
        DetailText.Text = "文件已就绪，点击「在沙箱中运行」。";
        StatusBar.IsOpen = false;
        HashText.Text = "正在计算 SHA-256…";
        _ = RefreshHashAsync(path);
    }

    private async Task RefreshHashAsync(string path)
    {
        try
        {
            var sha = await Task.Run(() => TrustStore.ComputeSha256File(path));
            if (string.Equals(_selectedPath, path, StringComparison.OrdinalIgnoreCase))
            {
                _lastHash = sha;
                HashText.Text = "SHA-256 " + sha[..16] + "…";
            }
        }
        catch
        {
            if (string.Equals(_selectedPath, path, StringComparison.OrdinalIgnoreCase))
            {
                HashText.Text = string.Empty;
            }
        }
    }

    private void Page_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = "松手送入沙箱";
            e.DragUIOverride.IsCaptionVisible = true;
        }
        else
        {
            e.AcceptedOperation = DataPackageOperation.None;
        }
    }

    private async void Page_Drop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            return;
        }

        try
        {
            var items = await e.DataView.GetStorageItemsAsync();
            var files = items.OfType<IStorageFile>()
                .Where(f => !string.IsNullOrWhiteSpace(f.Path))
                .Select(f => f.Path)
                .ToList();
            if (files.Count == 0)
            {
                ShowStatus("无法读取拖入内容", "请拖入一个本地样本文件。", InfoBarSeverity.Warning);
                return;
            }

            if (files.Count > 1)
            {
                ShowStatus("一次只运行一个样本", "已选择拖入列表中的第一个文件：" + Path.GetFileName(files[0]), InfoBarSeverity.Informational);
            }

            SetSelectedFile(files[0]);
        }
        catch (Exception ex)
        {
            ShowStatus("读取拖入文件失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private async void RunButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_selectedPath) || _cts is not null) return;
        var timeoutSec = TimeoutBox.SelectedIndex switch { 0 => 0, 1 => 4, 2 => 8, 3 => 12, 4 => 30, _ => 0 };
        _cts = timeoutSec > 0
            ? new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSec + 20))
            : new CancellationTokenSource();
        BusyRing.IsActive = true;
        RunButton.IsEnabled = false;
        ExportButton.IsEnabled = false;
        TrustButton.IsEnabled = false;
        VerdictText.Text = "沙箱运行中…";
        MetaText.Text = timeoutSec > 0
            ? $"运行时限 {timeoutSec} 秒 · 低完整性令牌 + Job Object"
            : "无时间限制 · 持续运行，点击「取消」结束 · 低完整性令牌 + Job Object";
        DetailText.Text = "样本已按原路径启动，正在观察子进程、网络、自启动与落地文件…";
        StatusBar.IsOpen = false;
        try
        {
            var path = _selectedPath;
            var result = await Task.Run(() =>
            {
                var data = ReadSamplePrefix(path);
                var sha = TrustStore.ComputeSha256File(path);
                var family = VirusFamilyModel.Classify(data, ApiStringAnalyzer.Analyze(data), EntropyAnalyzer.Analyze(data));
                var r = SandboxService.RunOnDiskFile(path, Path.GetFileName(path), timeoutSec * 1000, _cts.Token);
                return (r, family, sha);
            });

            var sb = result.r;
            var fam = result.family;
            _lastResult = sb;
            _lastFamily = fam;
            _lastHash = result.sha;
            HashText.Text = "SHA-256 " + result.sha[..16] + "…";
            VerdictText.Text = sb.Verdict switch
            {
                "malicious" => $"恶意 · 行为评分 {sb.Score} / 100",
                "suspicious" => $"可疑 · 行为评分 {sb.Score} / 100",
                _ => $"未发现明显恶意行为 · 行为评分 {sb.Score} / 100"
            };
            MetaText.Text = $"运行方式：{sb.Method} · {(sb.Executed ? "已在沙箱中真实运行" : "静态复核（未执行）")} · 耗时 {sb.ElapsedMs} ms" +
                            (fam.Recognized ? $" · 家族：{fam.Family}（置信度 {fam.Confidence}%）" : "");
            var lines = new List<string>();
            if (!string.IsNullOrWhiteSpace(sb.Summary)) lines.Add("摘要：" + sb.Summary);
            if (!string.IsNullOrWhiteSpace(fam.Detail)) lines.Add("家族依据：" + fam.Detail);
            if (sb.Reasons.Count > 0)
            {
                lines.Add("");
                lines.Add("行为时间线：");
                for (var i = 0; i < sb.Reasons.Count; i++) lines.Add($"{i + 1}. {sb.Reasons[i]}");
            }
            DetailText.Text = lines.Count > 0 ? string.Join("\n", lines) : "未观察到可疑行为。";
            ExportButton.IsEnabled = true;
            TrustButton.IsEnabled = File.Exists(path);
            Services.AuditLog.Write("onesync", "sandbox-ui-run", sb.IsMalicious, $"verdict={sb.Verdict} score={sb.Score} family={fam.Family} file={Path.GetFileName(path)}");
        }
        catch (OperationCanceledException)
        {
            VerdictText.Text = "已取消";
            DetailText.Text = "沙箱运行已取消，样本进程树已强制结束。";
        }
        catch (Exception ex)
        {
            VerdictText.Text = "沙箱运行失败";
            DetailText.Text = ex.Message;
        }
        finally
        {
            BusyRing.IsActive = false;
            RunButton.IsEnabled = true;
            _cts?.Dispose();
            _cts = null;
        }
    }

    private static byte[] ReadSamplePrefix(string path)
    {
        var fi = new FileInfo(path);
        if (fi.Length <= MaxAnalysisBytes)
        {
            return File.ReadAllBytes(path);
        }

        var buffer = new byte[MaxAnalysisBytes];
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = fs.Read(buffer, offset, buffer.Length - offset);
            if (read <= 0) break;
            offset += read;
        }

        if (offset < buffer.Length)
        {
            Array.Resize(ref buffer, offset);
        }

        return buffer;
    }

    private void ExportButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastResult is null || string.IsNullOrWhiteSpace(_selectedPath) || string.IsNullOrWhiteSpace(_lastHash))
        {
            return;
        }

        try
        {
            var baseName = Path.GetFileNameWithoutExtension(_selectedPath);
            foreach (var c in Path.GetInvalidFileNameChars())
            {
                baseName = baseName.Replace(c, '_');
            }

            var defaultName = $"WindGird27H2-沙箱复核-{baseName}-{DateTime.Now:yyyyMMdd-HHmmss}.md";
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            var savePath = NativeFileDialog.SaveFile(hwnd, "导出沙箱复核报告", defaultName,
                "Markdown 文档 (*.md)", "*.md", ".md");
            if (string.IsNullOrWhiteSpace(savePath))
            {
                return;
            }

            if (!savePath.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
            {
                savePath += ".md";
            }

            File.WriteAllText(savePath, BuildReport(), new UTF8Encoding(true));
            ShowStatus("复核报告已导出", savePath, InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("导出复核报告失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private string BuildReport()
    {
        var sb = _lastResult!;
        var fam = _lastFamily;
        var verdict = sb.Verdict switch
        {
            "malicious" => "恶意",
            "suspicious" => "可疑",
            _ => "未发现明显恶意行为"
        };

        var text = new StringBuilder();
        text.AppendLine("# WindGird 27H2 沙箱复核报告");
        text.AppendLine();
        text.AppendLine($"- 生成时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
        text.AppendLine($"- 样本文件：`{Path.GetFileName(_selectedPath)}`");
        text.AppendLine($"- 文件路径：`{_selectedPath}`");
        try
        {
            text.AppendLine($"- 文件大小：{new FileInfo(_selectedPath!).Length:N0} 字节");
        }
        catch
        {
            text.AppendLine("- 文件大小：未知");
        }
        text.AppendLine($"- SHA-256：`{_lastHash}`");
        text.AppendLine($"- 复核结论：{verdict}（行为评分 {sb.Score} / 100）");
        text.AppendLine($"- 运行方式：{sb.Method} · {(sb.Executed ? "已在沙箱中真实运行" : "静态复核（未执行）")}");
        text.AppendLine($"- 耗时：{sb.ElapsedMs} ms");
        if (fam is not null)
        {
            text.AppendLine($"- 家族判定：{(fam.Recognized ? fam.Family + $"（置信度 {fam.Confidence}%）" : "未识别")}");
        }

        text.AppendLine();
        text.AppendLine("## 摘要");
        text.AppendLine();
        text.AppendLine(string.IsNullOrWhiteSpace(sb.Summary) ? "（无摘要）" : sb.Summary);
        if (fam is not null && !string.IsNullOrWhiteSpace(fam.Detail))
        {
            text.AppendLine();
            text.AppendLine("## 家族依据");
            text.AppendLine();
            text.AppendLine(fam.Detail);
        }

        text.AppendLine();
        text.AppendLine("## 判定依据 / 行为时间线");
        text.AppendLine();
        if (sb.Reasons.Count == 0)
        {
            text.AppendLine("未观察到可疑行为。");
        }
        else
        {
            for (var i = 0; i < sb.Reasons.Count; i++)
            {
                text.AppendLine($"{i + 1}. {sb.Reasons[i]}");
            }
        }

        return text.ToString();
    }

    private async void TrustButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_selectedPath) || !File.Exists(_selectedPath))
        {
            ShowStatus("无法加入信任区", "样本文件已不存在或已被移动。", InfoBarSeverity.Error);
            return;
        }

        try
        {
            var path = _selectedPath;
            var name = Path.GetFileName(path);
            var sha = _lastHash ?? await Task.Run(() => TrustStore.ComputeSha256File(path));
            var ok = await DangerActionGuard.ConfirmAsync(
                XamlRoot,
                "确认信任这个文件？",
                $"文件：{name}\nSHA-256：{sha[..16]}…\n加入后该哈希会被直接放行，不再触发隔离；文件内容变化后哈希不同将自动失效。");
            if (!ok)
            {
                return;
            }

            TrustStore.Add(sha, path, name, 0d, "沙箱复核后手动信任");
            AuditLog.Write("trust", "add", true, path);
            ShowStatus("已加入信任区", $"已信任：{name}", InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("加入信任区失败", ex.Message, InfoBarSeverity.Error);
        }
    }

    private void ShowStatus(string title, string message, InfoBarSeverity severity)
    {
        StatusBar.Title = title;
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.IsOpen = true;
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        try { _cts?.Cancel(); } catch { }
    }
}
