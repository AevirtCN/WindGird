using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage.Pickers;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.Security;

namespace WindGird.UI.Views;

public sealed partial class SandboxPage : Page
{
    private string? _selectedPath;
    private CancellationTokenSource? _cts;

    public SandboxPage()
    {
        InitializeComponent();
    }

    private async void PickFileButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker
            {
                ViewMode = PickerViewMode.List,
                SuggestedStartLocation = PickerLocationId.Downloads
            };
            picker.FileTypeFilter.Add("*");
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
            WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);
            var file = await picker.PickSingleFileAsync();
            if (file is null) return;
            _selectedPath = file.Path;
            FilePathText.Text = _selectedPath;
            RunButton.IsEnabled = true;
            VerdictText.Text = "等待运行…";
            MetaText.Text = "—";
            DetailText.Text = "文件已就绪，点击「在沙箱中运行」。";
        }
        catch (Exception ex)
        {
            DetailText.Text = "选择文件失败：" + ex.Message;
        }
    }

    private async void RunButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_selectedPath) || _cts is not null) return;
        var timeoutSec = TimeoutBox.SelectedIndex switch { 0 => 4, 2 => 12, _ => 8 };
        _cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSec + 20));
        BusyRing.IsActive = true;
        RunButton.IsEnabled = false;
        VerdictText.Text = "沙箱运行中…";
        MetaText.Text = $"观察窗口 {timeoutSec} 秒 · 低完整性令牌 + Job Object";
        DetailText.Text = "样本已复制到独立沙箱目录并启动，正在观察子进程、网络、自启动与落地文件…";
        try
        {
            var path = _selectedPath;
            var result = await Task.Run(() =>
            {
                var data = File.ReadAllBytes(path);
                var family = VirusFamilyModel.Classify(data, ApiStringAnalyzer.Analyze(data), EntropyAnalyzer.Analyze(data));
                var r = SandboxService.RunOnDiskFile(path, Path.GetFileName(path), timeoutSec * 1000, _cts.Token);
                return (r, family);
            });

            var sb = result.r;
            var fam = result.family;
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

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        try { _cts?.Cancel(); } catch { }
    }
}
