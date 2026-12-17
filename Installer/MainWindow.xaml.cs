using System.Diagnostics;
using System.Reflection;
using System.Text;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Storage.Pickers;
using WindGird.Setup.Services;

namespace WindGird.Setup;

public sealed partial class MainWindow : Window
{
    private readonly CancellationTokenSource _cts = new();
    private bool _installing;
    private bool _finished;
    private string _installedExe = string.Empty;

    private const int Width_ = 940;
    private const int CompactHeight_ = 654;
    private const int LoggedHeight_ = 846;

    // 阶段状态：0..3 进行中，4 = 全部完成
    private int _step = -1;

    private static readonly SolidColorBrush PendingBg = Hex("#EEF3F9");
    private static readonly SolidColorBrush PendingFg = Hex("#7A8797");
    private static readonly SolidColorBrush ActiveBg = Hex("#E4EFFD");
    private static readonly SolidColorBrush ActiveFg = Hex("#0F6CBD");
    private static readonly SolidColorBrush DoneBg = Hex("#E6F5EA");
    private static readonly SolidColorBrush DoneFg = Hex("#1B7A3D");

    public MainWindow()
    {
        InitializeComponent();

        Title = "WindGird Plus 安装程序";
        AppWindow.Resize(new Windows.Graphics.SizeInt32(Width_, CompactHeight_));
        CenterOnScreen();
        TrySetWindowIcon();

        var args = Environment.GetCommandLineArgs().Skip(1).ToArray();
        SetupLog.Info("MainWindow 构造，参数: " + string.Join(" ", args));
        SetupLog.Info($"IsElevated={SetupEngine.IsElevated}, ExternalStage={Payload.ExternalStage ?? "(null)"}, HasExternalStage={Payload.HasExternalStage}");

        var dir = ReadArg(args, "--dir");
        PathBox.Text = string.IsNullOrWhiteSpace(dir) ? new InstallOptions().TargetDir : dir!;

        // 提权重启时把上一轮界面上的选项带回来，别悄悄恢复默认值
        if (args.Any(a => a.Equals("--no-cert", StringComparison.OrdinalIgnoreCase)))
        {
            CertCheck.IsChecked = false;
        }

        if (args.Any(a => a.Equals("--no-desk", StringComparison.OrdinalIgnoreCase)))
        {
            DeskCheck.IsChecked = false;
        }

        if (args.Any(a => a.Equals("--no-menu", StringComparison.OrdinalIgnoreCase)))
        {
            MenuCheck.IsChecked = false;
        }

        if (args.Any(a => a.Equals("--no-shell", StringComparison.OrdinalIgnoreCase)))
        {
            ShellCheck.IsChecked = false;
        }

        AdminBar.IsOpen = !SetupEngine.IsElevated;
        VersionText.Text = "v" + (Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0") + " Beta 公测版";

        if (!SetupEngine.IsElevated)
        {
            AppendLog("提示：当前不是管理员，安装根证书时会出现 UAC 提示（这是预期行为）。");
        }
        else
        {
            AppendLog("已获得管理员权限。");
        }

        // 提权重启后带 --resume：界面一显示就自动继续安装，不需要用户再点一次
        if (args.Any(a => a.Equals("--resume", StringComparison.OrdinalIgnoreCase)))
        {
            RootGrid.Loaded += OnRootLoadedForResume;
        }

        AppWindow.Closing += (_, e) =>
        {
            if (_installing && !_finished)
            {
                e.Cancel = true;
                AppendLog("安装进行中，先等它跑完（或点“取消”再关窗口）。");
            }
        };

        // 日志展开/收起时窗口跟着长高/变矮，避免大片空白或内容被挤
        LogExpander.RegisterPropertyChangedCallback(Expander.IsExpandedProperty, (_, _) =>
            ResizeHeight(LogExpander.IsExpanded ? LoggedHeight_ : CompactHeight_));
    }

    private async void OnRootLoadedForResume(object sender, RoutedEventArgs e)
    {
        RootGrid.Loaded -= OnRootLoadedForResume;
        try
        {
            await StartInstallAsync();
        }
        catch (Exception ex)
        {
            // 绝不让异常从 async void 里冒出去把整个进程打成 0xc000027b
            NotifyUnexpectedError(ex);
        }
    }

    /// <summary>兜底：异常写日志并显示在界面上，窗口保持可用。</summary>
    public void NotifyUnexpectedError(Exception? ex)
    {
        try
        {
            SetupLog.Error("界面线程未处理异常", ex);
            var message = ex?.Message ?? "未知错误";
            StatusText.Text = "安装程序遇到错误：" + message;
            AppendLog("ERROR：" + (ex?.ToString() ?? "未知错误"));
            if (!_finished)
            {
                _installing = false;
                SetBusy(false);
                InstallButton.Content = "重试";
                InstallButton.IsEnabled = true;
                Browse2Disable(false);
            }
        }
        catch
        {
            // 界面已损坏时只能依赖日志
        }
    }

    private static SolidColorBrush Hex(string hex)
    {
        var v = uint.Parse(hex.TrimStart('#'), System.Globalization.NumberStyles.HexNumber);
        return new SolidColorBrush(ColorHelper.FromArgb(255, (byte)(v >> 16), (byte)(v >> 8), (byte)v));
    }

    private void CenterOnScreen()
    {
        try
        {
            var area = Microsoft.UI.Windowing.DisplayArea.GetFromWindowId(
                AppWindow.Id, Microsoft.UI.Windowing.DisplayAreaFallback.Primary);
            var work = area.WorkArea;
            AppWindow.Move(new Windows.Graphics.PointInt32(
                work.X + (work.Width - AppWindow.Size.Width) / 2,
                work.Y + (work.Height - AppWindow.Size.Height) / 2));
        }
        catch
        {
            // 居中失败无所谓
        }
    }

    private void TrySetWindowIcon()
    {
        try
        {
            var ico = Path.Combine(AppContext.BaseDirectory, "Assets", "WindGird.ico");
            if (File.Exists(ico))
            {
                AppWindow.SetIcon(ico);
            }
        }
        catch
        {
            // 图标失败不影响安装
        }
    }

    private static string? ReadArg(string[] args, string name)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private InstallOptions BuildOptions() => new()
    {
        TargetDir = string.IsNullOrWhiteSpace(PathBox.Text) ? new InstallOptions().TargetDir : PathBox.Text.Trim(),
        InstallCertificate = CertCheck.IsChecked == true,
        DesktopShortcut = DeskCheck.IsChecked == true,
        StartMenuShortcut = MenuCheck.IsChecked == true,
        RegisterShellMenu = ShellCheck.IsChecked == true
    };

    // ================= 动效小工具 =================

    private static DoubleAnimation Anim(double from, double to, int ms, EasingFunctionBase? easing = null)
        => new()
        {
            From = from,
            To = to,
            Duration = new Duration(TimeSpan.FromMilliseconds(ms)),
            EasingFunction = easing ?? new CubicEase { EasingMode = EasingMode.EaseOut },
            EnableDependentAnimation = true
        };

    private static void Play(DependencyObject target, params (string Path, DoubleAnimation Animation)[] items)
    {
        try
        {
            var sb = new Storyboard();
            foreach (var (path, animation) in items)
            {
                Storyboard.SetTarget(animation, target);
                Storyboard.SetTargetProperty(animation, path);
                sb.Children.Add(animation);
            }

            sb.Begin();
        }
        catch (Exception ex)
        {
            // 动效只是锦上添花，失败绝不能拖垮安装流程
            SetupLog.Error("Storyboard 动画失败", ex);
        }
    }

    /// <summary>进度条数值平滑过渡，避免一格一格跳。</summary>
    private void AnimateBar(double percent)
    {
        try
        {
            var from = Bar.Value;
            if (Math.Abs(percent - from) < 0.4)
            {
                return;
            }

            Play(Bar, ("Value", Anim(from, percent, 420, new QuadraticEase { EasingMode = EasingMode.EaseOut })));
        }
        catch
        {
            try { Bar.Value = percent; } catch { }
        }
    }

    /// <summary>阶段胶囊：已完成的转绿、当前的转蓝、未开始的灰；刚完成的弹一下。</summary>
    private void SetSteps(int current)
    {
        if (current == _step)
        {
            return;
        }

        _step = current;

        var borders = new[] { Step1, Step2, Step3, Step4 };
        var texts = new[] { Step1Text, Step2Text, Step3Text, Step4Text };

        for (var i = 0; i < 4; i++)
        {
            var done = current > i;
            var active = current == i;

            borders[i].Background = done ? DoneBg : active ? ActiveBg : PendingBg;
            texts[i].Foreground = done ? DoneFg : active ? ActiveFg : PendingFg;
            texts[i].FontWeight = active || done ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal;

            if (done && borders[i].RenderTransform is not ScaleTransform st0)
            {
                st0 = new ScaleTransform { ScaleX = 1, ScaleY = 1 };
                borders[i].RenderTransformOrigin = new Windows.Foundation.Point(0.5, 0.5);
                borders[i].RenderTransform = st0;
            }

            if (done)
            {
                var st = (ScaleTransform)borders[i].RenderTransform;
                Play(st,
                    ("ScaleX", Anim(0.92, 1, 260, new BackEase { Amplitude = 0.6, EasingMode = EasingMode.EaseOut })),
                    ("ScaleY", Anim(0.92, 1, 260, new BackEase { Amplitude = 0.6, EasingMode = EasingMode.EaseOut })));
            }
        }
    }

    /// <summary>失败时把当前阶段标红并轻微抖一下，让用户一眼看到卡在哪。</summary>
    private void MarkStepFailed()
    {
        try
        {
            var index = Math.Clamp(_step, 0, 3);
            var borders = new[] { Step1, Step2, Step3, Step4 };
            var texts = new[] { Step1Text, Step2Text, Step3Text, Step4Text };

            borders[index].Background = Hex("#FDECEC");
            texts[index].Foreground = Hex("#B3261E");

            if (borders[index].RenderTransform is not ScaleTransform st)
            {
                borders[index].RenderTransformOrigin = new Windows.Foundation.Point(0.5, 0.5);
                st = new ScaleTransform { ScaleX = 1, ScaleY = 1 };
                borders[index].RenderTransform = st;
            }

            // 同一个 Storyboard 里不能用多条动画同时打同一个属性（WinUI 会抛
            // 0x800f1000 并让整个进程 0xc000027b 崩溃），所以用关键帧动画做抖动。
            var shake = new Storyboard();
            var wobble = new DoubleAnimationUsingKeyFrames
            {
                Duration = new Duration(TimeSpan.FromMilliseconds(300)),
                EnableDependentAnimation = true
            };
            wobble.KeyFrames.Add(new DiscreteDoubleKeyFrame { KeyTime = TimeSpan.Zero, Value = 1 });
            wobble.KeyFrames.Add(new EasingDoubleKeyFrame { KeyTime = TimeSpan.FromMilliseconds(60), Value = 0.95 });
            wobble.KeyFrames.Add(new EasingDoubleKeyFrame { KeyTime = TimeSpan.FromMilliseconds(120), Value = 1 });
            wobble.KeyFrames.Add(new EasingDoubleKeyFrame { KeyTime = TimeSpan.FromMilliseconds(180), Value = 0.96 });
            wobble.KeyFrames.Add(new EasingDoubleKeyFrame { KeyTime = TimeSpan.FromMilliseconds(240), Value = 1 });
            wobble.KeyFrames.Add(new EasingDoubleKeyFrame { KeyTime = TimeSpan.FromMilliseconds(300), Value = 0.98 });
            Storyboard.SetTarget(wobble, st);
            Storyboard.SetTargetProperty(wobble, "ScaleX");
            shake.Children.Add(wobble);

            shake.Begin();
        }
        catch (Exception ex)
        {
            SetupLog.Error("MarkStepFailed 动效失败", ex);
        }
    }

    private void ShowDoneMark()
    {
        try
        {
            DoneIcon.Visibility = Visibility.Visible;
            DoneIcon.RenderTransformOrigin = new Windows.Foundation.Point(0.5, 0.5);
            var st = new ScaleTransform { ScaleX = 0.2, ScaleY = 0.2 };
            DoneIcon.RenderTransform = st;
            var ease = new BackEase { Amplitude = 0.9, EasingMode = EasingMode.EaseOut };
            Play(st, ("ScaleX", Anim(0.2, 1, 460, ease)), ("ScaleY", Anim(0.2, 1, 460, ease)));
        }
        catch (Exception ex)
        {
            SetupLog.Error("ShowDoneMark 动效失败", ex);
        }
    }

    private void SetBusy(bool busy)
    {
        BusyRing.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        BusyRing.IsActive = busy;
    }

    // 日志展开/收起时窗口跟着长高/变矮，避免大片空白或内容被挤
    private void ResizeHeight(int height)
    {
        try
        {
            if (AppWindow.Size.Height != height)
            {
                AppWindow.Resize(new Windows.Graphics.SizeInt32(AppWindow.Size.Width, height));
            }
        }
        catch
        {
            // 尺寸调整失败不影响功能
        }
    }

    // ================= 交互 =================

    private async void Browse_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FolderPicker { SuggestedStartLocation = PickerLocationId.ComputerFolder };
            picker.FileTypeFilter.Add("*");

            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
            WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);

            var folder = await picker.PickSingleFolderAsync();
            if (folder is not null)
            {
                PathBox.Text = folder.Path;
            }
        }
        catch (Exception ex)
        {
            AppendLog("选择目录失败：" + ex.Message);
        }
    }

    private async void Install_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_finished)
            {
                LaunchInstalled();
                return;
            }

            await StartInstallAsync();
        }
        catch (Exception ex)
        {
            NotifyUnexpectedError(ex);
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        if (_installing && !_finished)
        {
            _cts.Cancel();
            AppendLog("正在取消…");
            return;
        }

        Close();
    }

    private async Task StartInstallAsync()
    {
        if (_installing)
        {
            return;
        }

        var options = BuildOptions();

        if (options.InstallCertificate && !SetupEngine.IsElevated)
        {
            var dialog = new ContentDialog
            {
                XamlRoot = RootGrid.XamlRoot,
                Title = "需要管理员权限",
                Content = "把根证书装进“受信任的根证书颁发机构”，以及往 Program Files 写文件，都需要管理员权限。\n\n"
                          + "点“继续”后 Windows 会弹出 UAC，同意后安装会自动接着跑。\n"
                          + "如果不想装证书，也可以取消勾选后再点安装（签名信任校验会受影响）。",
                PrimaryButtonText = "继续",
                CloseButtonText = "取消",
                DefaultButton = ContentDialogButton.Primary
            };

            if (await dialog.ShowAsync() != ContentDialogResult.Primary)
            {
                return;
            }

            RelaunchElevated(options);
            return;
        }

        await RunAsync(options);
    }

    private static string Quote(string value) => "\"" + value.Replace("\"", "\\\"") + "\"";

    /// <summary>用 runas 重新拉起自己（带同一套选项和同一份载荷目录），当前窗口退出。</summary>
    private void RelaunchElevated(InstallOptions options)
    {
        try
        {
            var sb = new StringBuilder();
            sb.Append("--resume --dir ").Append(Quote(options.TargetDir));

            // 关键：把 Boot 解包出来的安装文件位置一起带过去。
            // 丢了 --payload-dir，提权实例就会去找“不存在的内嵌载荷”而直接失败。
            if (!string.IsNullOrWhiteSpace(Payload.ExternalStage))
            {
                sb.Append(" --payload-dir ").Append(Quote(Payload.ExternalStage!));
            }

            if (!options.InstallCertificate) sb.Append(" --no-cert");
            if (!options.DesktopShortcut) sb.Append(" --no-desk");
            if (!options.StartMenuShortcut) sb.Append(" --no-menu");
            if (!options.RegisterShellMenu) sb.Append(" --no-shell");

            var exe = Environment.ProcessPath!;
            var startInfo = new ProcessStartInfo(exe)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = sb.ToString(),
                // 提权后的默认工作目录会变成 System32，显式钉回安装器目录，
                // 避免依赖相对路径的 WinUI 资源解析出问题。
                WorkingDirectory = Path.GetDirectoryName(exe) ?? AppContext.BaseDirectory
            };

            SetupLog.Info("提权重启: " + exe + " " + startInfo.Arguments + " (cwd=" + startInfo.WorkingDirectory + ")");
            Process.Start(startInfo);
            Close();
        }
        catch (Exception ex)
        {
            SetupLog.Error("提权重启失败", ex);
            AppendLog("提权失败（可能是 UAC 被拒绝）：" + ex.Message);
            StatusText.Text = "提权失败，无法继续安装。";
        }
    }

    private async Task RunAsync(InstallOptions options)
    {
        try
        {
            _installing = true;
            _finished = false;

            InstallButton.IsEnabled = false;
            Browse2Disable(true);
            SetBusy(true);
            DoneIcon.Visibility = Visibility.Collapsed;
            Bar.Value = 0;
            _step = -1;
            SetSteps(0);
            PercentText.Text = "0%";
            StatusText.Text = "开始安装…";
            LogExpander.IsExpanded = true;

            var progress = new Progress<ProgressReport>(report =>
            {
                try
                {
                    if (!string.IsNullOrEmpty(report.Message))
                    {
                        AppendLog(report.Message);
                        StatusText.Text = report.Message;
                    }

                    if (report.Fraction is { } fraction)
                    {
                        var percent = Math.Clamp(fraction * 100, 0, 100);
                        AnimateBar(percent);
                        PercentText.Text = $"{percent:0}%";
                        SetSteps(fraction < 0.30 ? 0 : fraction < 0.55 ? 1 : fraction < 0.68 ? 2 : fraction < 0.93 ? 3 : 4);
                    }
                }
                catch (Exception ex)
                {
                    // 进度回调在 UI 线程上执行，抛出去就是 stowed exception 闪退
                    SetupLog.Error("进度回调异常", ex);
                }
            });

            var result = await SetupEngine.RunAsync(options, progress, _cts.Token);

            _installing = false;
            SetBusy(false);

            if (result.Success)
            {
                _finished = true;
                _installedExe = result.ExecutablePath;
                SetSteps(4);
                AnimateBar(100);
                PercentText.Text = "100%";
                ShowDoneMark();
                StatusText.Text = result.CertificateInstalled
                    ? "安装完成：根证书已进系统受信任 CA，程序已就位。"
                    : "安装完成。（证书此前已存在，未重复安装）";
                InstallButton.Content = "启动 WindGird";
                InstallButton.IsEnabled = true;
                CancelButton.Content = "关闭";
                LogExpander.IsExpanded = false;
                AppendLog("======== 安装完成 ========");
                AppendLog("程序位置：" + result.ExecutablePath);
                SetupLog.Info("安装成功: " + result.ExecutablePath);
            }
            else
            {
                // 失败时把当前阶段标红，别让界面看起来还在“进行中”
                SetupLog.Info("安装失败: " + result.Message);
                MarkStepFailed();
                StatusText.Text = "安装未完成：" + result.Message;
                AppendLog("安装失败：" + result.Message);
                if (result.Message.Contains("denied", StringComparison.OrdinalIgnoreCase)
                    || result.Message.Contains("拒绝访问"))
                {
                    AppendLog("提示：这个位置要管理员权限。点“开始安装”同意 UAC，或把安装目录换到用户目录下。");
                }

                InstallButton.Content = "重试";
                InstallButton.IsEnabled = true;
                Browse2Disable(false);
            }
        }
        catch (Exception ex)
        {
            // 包括 SetupEngine 之外任何意外，统一转成界面错误，绝不闪退
            _installing = false;
            SetBusy(false);
            SetupLog.Error("RunAsync 未处理异常", ex);
            try
            {
                MarkStepFailed();
            }
            catch
            {
            }

            StatusText.Text = "安装未完成：" + ex.Message;
            AppendLog("安装失败：" + ex.Message);
            InstallButton.Content = "重试";
            InstallButton.IsEnabled = true;
            Browse2Disable(false);
        }
    }

    private void Browse2Disable(bool disabled)
    {
        PathBox.IsEnabled = !disabled;
        BrowseButton.IsEnabled = !disabled;
        CertCheck.IsEnabled = !disabled;
        DeskCheck.IsEnabled = !disabled;
        MenuCheck.IsEnabled = !disabled;
        ShellCheck.IsEnabled = !disabled;
    }

    private void LaunchInstalled()
    {
        try
        {
            if (File.Exists(_installedExe))
            {
                Process.Start(new ProcessStartInfo(_installedExe)
                {
                    UseShellExecute = true,
                    WorkingDirectory = Path.GetDirectoryName(_installedExe)
                });
            }
        }
        catch (Exception ex)
        {
            AppendLog("启动失败：" + ex.Message);
        }

        Close();
    }

    private void AppendLog(string message)
    {
        try
        {
            LogText.Text += $"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}";
            LogScroll.ChangeView(null, LogScroll.ScrollableHeight, null, true);
        }
        catch (Exception ex)
        {
            SetupLog.Error("AppendLog 失败", ex);
        }
    }
}