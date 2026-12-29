using System.Diagnostics;
using System.Reflection;
using System.Text;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Storage;
using Windows.Storage.Pickers;
using WindGird.Setup.Services;

namespace WindGird.Setup;

public sealed partial class MainWindow : Window
{
    private readonly CancellationTokenSource _cts = new();
    private bool _installing;
    private bool _finished;
    private string _installedExe = string.Empty;
    private bool _isDev;
    private bool _devProbeDone;
    private bool _devBlocked;
    private bool _bitLockerConfirmed;
    private DevEnvInfo? _devEnv;
    private string _installMode = "update";
    private string? _backupDir;
    private bool _modeResolved;
    private readonly Stopwatch _etaClock = new();
    private readonly List<(double T, double F)> _etaSamples = new();

    private const int Width_ = 940;
    private const int CompactHeight_ = 654;
    private const int LoggedHeight_ = 846;
    private const int DevCompactHeight_ = 902;
    private const int DevLoggedHeight_ = 1086;

    private int CompactHeight => _isDev ? DevCompactHeight_ : CompactHeight_;
    private int LoggedHeight => _isDev ? DevLoggedHeight_ : LoggedHeight_;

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

        var args = Environment.GetCommandLineArgs().Skip(1).ToArray();
        _isDev = DevEdition.IsDevStage(Payload.ExternalStage);

        Title = _isDev ? "WindGird For Development 安装程序" : "WindGird Plus 安装程序";
        AppWindow.Resize(new Windows.Graphics.SizeInt32(Width_, CompactHeight));
        CenterOnScreen();
        TrySetWindowIcon();
        SetupLog.Info("MainWindow 构造，参数: " + string.Join(" ", args));
        SetupLog.Info($"IsElevated={SetupEngine.IsElevated}, ExternalStage={Payload.ExternalStage ?? "(null)"}, HasExternalStage={Payload.HasExternalStage}");

        var dir = ReadArg(args, "--dir");
        PathBox.Text = string.IsNullOrWhiteSpace(dir) ? new InstallOptions().TargetDir : dir!;

        // 提权重启后把已选择的安装方式带回来
        var modeArg = ReadArg(args, "--install-mode");
        if (!string.IsNullOrWhiteSpace(modeArg))
        {
            _installMode = modeArg!.Trim().Equals("fresh", StringComparison.OrdinalIgnoreCase) ? "fresh" : "update";
        }

        _backupDir = ReadArg(args, "--backup-dir");
        _modeResolved = args.Any(a => a.Equals("--resume", StringComparison.OrdinalIgnoreCase));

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
        VersionText.Text = "v" + (Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0");

        if (_isDev)
        {
            ConfigureDevelopmentUi(args);
        }

        if (!SetupEngine.IsElevated)
        {
            AppendLog("提示：当前不是管理员，安装根证书时会出现 UAC 提示（这是预期行为）。");
        }
        else
        {
            AppendLog("已获得管理员权限。");
        }

        // 普通启动：先检测是否已安装，让用户选择更新安装 / 全新安装 / 恢复我的配置
        if (!_modeResolved)
        {
            InstallButton.IsEnabled = false;
            RootGrid.Loaded += OnRootLoadedForMode;
        }
        else
        {
            ApplyModeUi();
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
            ResizeHeight(LogExpander.IsExpanded ? LoggedHeight : CompactHeight));
    }

    // ================= 开发版（内核驱动 + 测试签名）=================

    private void ConfigureDevelopmentUi(string[] args)
    {
        DevWarningPanel.Visibility = Visibility.Visible;
        BrandTitleText.Text = "WindGird For Development";
        BrandSubText.Text = "本地恶意软件扫描引擎 · 内核驱动开发测试版";
        VersionText.Text = "For Development · v" + (Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0");

        // 开发版必须安装证书链（根证书 + 测试签名证书），不允许取消
        CertCheck.IsChecked = true;
        CertCheck.IsEnabled = false;
        CertCheck.Content = "安装根证书与测试签名证书（开发版必须）";

        Step2Text.Text = "安装证书（含测试签名证书）";
        Step3Text.Text = "写入程序与内核驱动";
        Step4Text.Text = "测试签名与快捷方式";
        FootText.Text = "卸载即恢复 testsigning off　·　静默安装需加 --accept-dev-risk";

        // 提权重启后把勾选状态带回来（用户在上一轮窗口里已经确认过）
        if (args.Any(a => a.Equals("--dev-confirmed", StringComparison.OrdinalIgnoreCase)))
        {
            DevConfirmCheck.IsChecked = true;
        }

        if (args.Any(a => a.Equals("--bitlocker-confirmed", StringComparison.OrdinalIgnoreCase)))
        {
            _bitLockerConfirmed = true;
        }

        InstallButton.IsEnabled = false;
        AppendLog("检测到 WindGird For Development 安装包：将开启 testsigning 并安装内核驱动 WindGirdKernel.sys。");
        RootGrid.Loaded += OnRootLoadedForDevProbe;
    }

    private async void OnRootLoadedForDevProbe(object sender, RoutedEventArgs e)
    {
        RootGrid.Loaded -= OnRootLoadedForDevProbe;
        await RefreshDevProbeAsync();
    }

    private async Task RefreshDevProbeAsync()
    {
        try
        {
            var info = await Task.Run(() => DevEnvironmentProbe.Probe());
            ApplyDevEnv(info, log: true);
        }
        catch (Exception ex)
        {
            SetupLog.Error("开发版环境探测失败", ex);
            DevEnvText.Text = "环境检测失败：" + ex.Message + "（仍可继续，安装时会再次检查）";
        }
    }

    private void ApplyDevEnv(DevEnvInfo info, bool log)
    {
        _devEnv = info;
        _devProbeDone = true;
        _devBlocked = info.BlockingReason is not null;

        var sb = new StringBuilder();
        sb.Append("系统状态 → ").Append(info.Summary);

        if (info.BlockingReason is { } reason)
        {
            sb.Append(Environment.NewLine).Append("✖ ").Append(reason);
        }

        foreach (var warning in info.SoftWarnings)
        {
            sb.Append(Environment.NewLine).Append("• ").Append(warning);
        }

        DevEnvText.Text = sb.ToString();

        if (log)
        {
            AppendLog("环境检测：" + info.Summary);
            if (info.BlockingReason is { } block)
            {
                AppendLog("无法安装：" + block);
                AppendLog("已禁用“开始安装”按钮。请关闭 Secure Boot 后重新运行安装程序。");
            }

            foreach (var warning in info.SoftWarnings)
            {
                AppendLog("风险提示：" + warning);
            }
        }

        RefreshInstallButtonForDev();
    }

    private void DevConfirm_Changed(object sender, RoutedEventArgs e)
    {
        if (!_isDev || _installing || _finished)
        {
            return;
        }

        AppLogCheckedChanged();
    }

    private void AppLogCheckedChanged()
    {
        try
        {
            var isChecked = DevConfirmCheck.IsChecked == true;
            AppendLog(isChecked
                ? "用户已勾选确认：知晓测试签名模式对游戏/反作弊的影响，继续安装开发版。"
                : "已取消风险确认，安装按钮已禁用。");
        }
        catch
        {
            // 忽略
        }

        RefreshInstallButtonForDev();
    }

    private void RefreshInstallButtonForDev()
    {
        if (!_isDev || _installing || _finished)
        {
            return;
        }

        InstallButton.IsEnabled = _modeResolved && DevConfirmCheck.IsChecked == true && !_devBlocked;
    }

    // ================= 安装方式选择（检测已安装版本 / 全新安装 / 更新安装 / 恢复配置）=================

    private async void OnRootLoadedForMode(object sender, RoutedEventArgs e)
    {
        RootGrid.Loaded -= OnRootLoadedForMode;
        try
        {
            var resolved = await ResolveModeInteractiveAsync();
            if (!resolved)
            {
                Close();
            }
        }
        catch (Exception ex)
        {
            NotifyUnexpectedError(ex);
        }
    }

    private async Task<bool> ResolveModeInteractiveAsync()
    {
        while (true)
        {
            var info = UserDataBackup.Detect(PathBox.Text);
            if (info.Installed && !string.IsNullOrWhiteSpace(info.TargetDir))
            {
                PathBox.Text = info.TargetDir;
                AppendLog($"检测到已安装 WindGird{(info.IsDevelopment ? " For Development" : " Plus")} v{info.Version}：{info.TargetDir}");
            }

            var choice = await AskModeAsync(info);
            if (choice is null)
            {
                return false;
            }

            if (choice == "update")
            {
                _installMode = "update";
                _backupDir = null;
                _modeResolved = true;
                ApplyModeUi();
                AppendLog("已选择：更新安装（仅替换有变化的文件，保留现有配置）。");
                return true;
            }

            if (choice == "fresh")
            {
                string? backupDir = null;
                if (info.Installed || info.HasUserData)
                {
                    var options = await AskFreshOptionsAsync(info);
                    if (!options.Confirmed)
                    {
                        continue; // 返回上一步重新选择
                    }

                    backupDir = options.BackupDir;
                }

                _installMode = "fresh";
                _backupDir = backupDir;
                _modeResolved = true;
                ApplyModeUi();
                AppendLog(backupDir is null
                    ? "已选择：全新安装（将彻底删除旧程序与全部用户配置）。"
                    : $"已选择：全新安装，并先把原配置备份到：{backupDir}");
                return true;
            }

            // restore
            var binPath = await PickBackupFileAsync();
            if (binPath is null)
            {
                continue; // 取消选文件，回到方式选择
            }

            await RunRestoreAsync(binPath);
            return true; // 恢复结果留在窗口里展示；点“关闭/启动”由 _finished 分支处理
        }
    }

    private async Task<string?> AskModeAsync(ExistingInstallInfo info)
    {
        var panel = new StackPanel { Spacing = 10 };
        if (info.Installed)
        {
            panel.Children.Add(new TextBlock
            {
                Text = $"检测到已安装 WindGird{(info.IsDevelopment ? " For Development" : " Plus")} v{info.Version}\n安装位置：{info.TargetDir}\n\n请选择本次要执行的操作：",
                TextWrapping = TextWrapping.Wrap
            });
        }
        else
        {
            panel.Children.Add(new TextBlock
            {
                Text = info.HasUserData
                    ? "未检测到已安装的程序，但本机存在 WindGird 用户配置。请选择本次要执行的操作："
                    : "请选择本次要执行的操作：",
                TextWrapping = TextWrapping.Wrap
            });
        }

        var radios = new RadioButtons();
        if (info.Installed)
        {
            radios.Items.Add("更新安装（推荐）：仅替换有变化的程序文件，保留现有程序与用户配置");
        }

        radios.Items.Add("全新安装：彻底删除原程序与全部用户配置（可选先备份配置为 .bin）");
        radios.Items.Add("恢复我的配置：选择之前备份的 .bin 文件，把用户配置恢复到本机");
        radios.SelectedIndex = 0;

        panel.Children.Add(radios);

        var dialog = new ContentDialog
        {
            XamlRoot = RootGrid.XamlRoot,
            Title = info.Installed ? "检测到已安装的 WindGird" : "WindGird Plus 安装程序",
            Content = panel,
            PrimaryButtonText = "下一步",
            CloseButtonText = "退出安装",
            DefaultButton = ContentDialogButton.Primary
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return null;
        }

        var index = radios.SelectedIndex;
        if (info.Installed)
        {
            return index switch { 0 => "update", 1 => "fresh", 2 => "restore", _ => "update" };
        }

        return index switch { 0 => "fresh", 1 => "restore", _ => "fresh" };
    }

    private async Task<(bool Confirmed, string? BackupDir)> AskFreshOptionsAsync(ExistingInstallInfo info)
    {
        var DEFAULT_DIR = UserDataBackup.DefaultBackupDirectory;
        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(new TextBlock
        {
            Text = "全新安装会彻底删除旧程序与全部用户配置（settings.json、历史、隔离区、信任区、OAuth 凭据等），此操作无法撤销。",
            TextWrapping = TextWrapping.Wrap,
            Foreground = Hex("#B3261E")
        });

        var keepCheck = new CheckBox
        {
            Content = "保留原配置：先把原配置全部压缩为 .bin 备份，之后再运行安装程序选择“恢复我的配置”即可恢复",
            IsChecked = true
        };
        panel.Children.Add(keepCheck);

        var dirLabel = new TextBlock { Text = "备份存储目录：", FontSize = 12 };
        var dirBox = new TextBox
        {
            Text = DEFAULT_DIR,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 12
        };
        var browseButton = new Button { Content = "选择目录…" };
        var dirRow = new Grid { ColumnSpacing = 8 };
        dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(dirBox, 0);
        Grid.SetColumn(browseButton, 1);
        dirRow.Children.Add(dirBox);
        dirRow.Children.Add(browseButton);

        var backupPanel = new StackPanel { Spacing = 6 };
        backupPanel.Children.Add(dirLabel);
        backupPanel.Children.Add(dirRow);
        backupPanel.Children.Add(new TextBlock
        {
            Text = "备份文件名为 WindGirdConfigBackup-日期-时间.bin（ZIP 容器，扩展名 .bin）。只备份配置（设置/历史/信任区/登录凭据等），不包含隔离区样本、沙箱临时文件、OTA 下载缓存与回滚金库 RollbackVault。",
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
            Foreground = Hex("#7A8797")
        });
        panel.Children.Add(backupPanel);

        var errorText = new TextBlock
        {
            Foreground = Hex("#B3261E"),
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            Visibility = Visibility.Collapsed
        };
        panel.Children.Add(errorText);

        void Sync()
        {
            var on = keepCheck.IsChecked == true;
            backupPanel.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
            errorText.Visibility = Visibility.Collapsed;
        }

        keepCheck.Checked += (_, _) => Sync();
        keepCheck.Unchecked += (_, _) => Sync();
        Sync();

        browseButton.Click += async (_, _) =>
        {
            try
            {
                var picker = new FolderPicker { SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
                picker.FileTypeFilter.Add("*");
                var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
                WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);
                var folder = await picker.PickSingleFolderAsync();
                if (folder is not null)
                {
                    dirBox.Text = folder.Path;
                    errorText.Visibility = Visibility.Collapsed;
                }
            }
            catch (Exception ex)
            {
                errorText.Text = "选择目录失败：" + ex.Message;
                errorText.Visibility = Visibility.Visible;
            }
        };

        var dialog = new ContentDialog
        {
            XamlRoot = RootGrid.XamlRoot,
            Title = "全新安装选项",
            Content = panel,
            PrimaryButtonText = "确认全新安装",
            CloseButtonText = "返回上一步",
            DefaultButton = ContentDialogButton.Primary
        };

        dialog.PrimaryButtonClick += (_, args) =>
        {
            if (keepCheck.IsChecked != true)
            {
                return;
            }

            var path = (dirBox.Text ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(path))
            {
                errorText.Text = "请选择配置备份的存储目录，或取消勾选“保留原配置”。";
                errorText.Visibility = Visibility.Visible;
                args.Cancel = true;
                return;
            }

            try
            {
                var full = Path.GetFullPath(path);
                var userData = Path.GetFullPath(UserDataBackup.UserDataDir)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                var roaming = Path.GetFullPath(UserDataBackup.RoamingDataDir)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                        .Equals(userData, StringComparison.OrdinalIgnoreCase) ||
                    full.StartsWith(userData + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
                    full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                        .Equals(roaming, StringComparison.OrdinalIgnoreCase) ||
                    full.StartsWith(roaming + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    errorText.Text = "备份目录不能在 WindGird 用户配置目录里（全新安装会清空该目录），请换一个目录。";
                    errorText.Visibility = Visibility.Visible;
                    args.Cancel = true;
                }
            }
            catch (Exception ex)
            {
                errorText.Text = "备份目录无效：" + ex.Message;
                errorText.Visibility = Visibility.Visible;
                args.Cancel = true;
            }
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary)
        {
            return (false, null);
        }

        return (true, keepCheck.IsChecked == true ? dirBox.Text.Trim() : null);
    }

    private async Task<string?> PickBackupFileAsync()
    {
        try
        {
            var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.DocumentsLibrary };
            picker.FileTypeFilter.Add(".bin");
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
            WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);
            var file = await picker.PickSingleFileAsync();
            return file?.Path;
        }
        catch (Exception ex)
        {
            AppendLog("选择备份文件失败：" + ex.Message);
            return null;
        }
    }

    private async Task RunRestoreAsync(string binPath)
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
            StatusText.Text = "正在恢复用户配置…";
            PercentText.Text = "0%";
            LogExpander.IsExpanded = true;

            void UiLog(string message)
            {
                DispatcherQueue.TryEnqueue(() =>
                {
                    AppendLog(message);
                    StatusText.Text = message;
                });
            }

            var result = await Task.Run(() => UserDataBackup.Restore(binPath, UiLog));

            _installing = false;
            SetBusy(false);
            _finished = true;
            SetSteps(4);
            AnimateBar(100);
            PercentText.Text = "100%";
            ShowDoneMark();

            var info = UserDataBackup.Detect(PathBox.Text);
            _installedExe = info.Installed ? Path.Combine(info.TargetDir, "WindGird.exe") : string.Empty;
            StatusText.Text = $"配置已恢复：{result.FileCount} 个文件（{result.Bytes / 1024.0 / 1024.0:0.0} MB）";
            AppendLog($"配置恢复成功：{result.FileCount} 个文件，备份创建于 {result.CreatedUtc}（版本 {result.AppVersion}）。");
            InstallButton.Content = string.IsNullOrEmpty(_installedExe) ? "关闭" : "启动 WindGird";
            InstallButton.IsEnabled = true;
            CancelButton.Content = "关闭";
            LogExpander.IsExpanded = false;
        }
        catch (Exception ex)
        {
            _installing = false;
            _finished = true;
            SetBusy(false);
            SetupLog.Error("恢复配置失败", ex);
            MarkStepFailed();
            StatusText.Text = "恢复配置失败：" + ex.Message;
            AppendLog("恢复配置失败：" + ex.Message);
            InstallButton.Content = "关闭";
            InstallButton.IsEnabled = true;
            Browse2Disable(false);
        }
    }

    private void ApplyModeUi()
    {
        try
        {
            if (_installMode == "fresh")
            {
                InstallButton.Content = "开始全新安装";
                StatusText.Text = string.IsNullOrWhiteSpace(_backupDir)
                    ? "准备全新安装：将彻底删除旧程序与全部用户配置。"
                    : "准备全新安装：将先把原配置备份为 .bin，再彻底删除旧程序与用户配置。";
            }
            else
            {
                InstallButton.Content = "开始更新安装";
                StatusText.Text = "准备更新安装：仅替换有变化的文件，保留现有配置。";
            }

            if (_isDev)
            {
                RefreshInstallButtonForDev();
            }
            else
            {
                InstallButton.IsEnabled = !_installing && !_finished;
            }
        }
        catch
        {
            // 忽略
        }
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
                InstallButton.IsEnabled = !_isDev || (DevConfirmCheck.IsChecked == true && !_devBlocked);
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
        RegisterShellMenu = ShellCheck.IsChecked == true,
        DevRiskAccepted = _isDev && DevConfirmCheck.IsChecked == true,
        BitLockerRiskAccepted = _isDev && _bitLockerConfirmed,
        InstallMode = _installMode,
        BackupDir = _backupDir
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

    /// <summary>
    /// 进度条跟真实百分比直接同步。之前每次更新都启动 420ms Storyboard，
    /// 高频刷新时既追赶不上真实进度，也可能在动画未结束时重入造成 WinUI 原生崩溃。
    /// </summary>
    private void AnimateBar(double percent)
    {
        try
        {
            Bar.Value = Math.Clamp(percent, 0, 100);
        }
        catch
        {
            // 数值更新失败不影响安装
        }
    }

    private void ResetEta()
    {
        _etaClock.Restart();
        _etaSamples.Clear();
        EtaText.Text = string.Empty;
    }

    private void UpdateEta(double fraction)
    {
        try
        {
            if (fraction >= 0.995)
            {
                EtaText.Text = string.Empty;
                return;
            }

            var t = _etaClock.Elapsed.TotalSeconds;
            _etaSamples.Add((t, fraction));
            while (_etaSamples.Count > 2 && t - _etaSamples[0].T > 5.0)
            {
                _etaSamples.RemoveAt(0);
            }

            if (t < 1.2 || fraction <= 0.02)
            {
                EtaText.Text = "预计剩余计算中…";
                return;
            }

            double rate;
            var first = _etaSamples[0];
            var last = _etaSamples[^1];
            var dt = Math.Max(0.2, last.T - first.T);
            var df = last.F - first.F;
            rate = df > 0.004 ? df / dt : fraction / Math.Max(0.5, t);
            if (rate <= 1e-5 || double.IsNaN(rate) || double.IsInfinity(rate))
            {
                EtaText.Text = string.Empty;
                return;
            }

            var eta = (1 - fraction) / rate;
            if (double.IsNaN(eta) || double.IsInfinity(eta) || eta < 0 || eta > 2 * 3600)
            {
                EtaText.Text = string.Empty;
                return;
            }

            EtaText.Text = $"预计剩余 {FormatEta(eta)}";
        }
        catch
        {
            EtaText.Text = string.Empty;
        }
    }

    private static string FormatEta(double seconds)
    {
        if (seconds <= 0.8)
        {
            return "不到 1 秒";
        }

        var total = (int)Math.Round(seconds);
        if (total < 60)
        {
            return $"约 {total} 秒";
        }

        if (total < 3600)
        {
            return $"约 {total / 60} 分 {total % 60:00} 秒";
        }

        return $"约 {total / 3600} 小时 {(total % 3600) / 60} 分";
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
        if (_installing || !_modeResolved)
        {
            return;
        }

        var options = BuildOptions();

        if (_isDev)
        {
            if (DevConfirmCheck.IsChecked != true)
            {
                AppendLog("请先勾选红字风险确认复选框，才能继续安装 WindGird For Development。");
                InstallButton.IsEnabled = false;
                return;
            }

            if (!_devProbeDone)
            {
                await RefreshDevProbeAsync();
            }

            if (_devEnv?.BlockingReason is { } blockReason)
            {
                var blocked = new ContentDialog
                {
                    XamlRoot = RootGrid.XamlRoot,
                    Title = "无法安装：Secure Boot 已开启",
                    Content = blockReason,
                    CloseButtonText = "知道了"
                };
                await blocked.ShowAsync();
                return;
            }

            if (_devEnv?.BitLocker == true && !_bitLockerConfirmed)
            {
                var bitlockerDialog = new ContentDialog
                {
                    XamlRoot = RootGrid.XamlRoot,
                    Title = "BitLocker 已开启：请先确认已备份恢复密钥",
                    Content = "安装会执行 bcdedit /set testsigning on 修改启动配置。修改启动配置并重启后，"
                              + "Windows 可能要求输入 BitLocker 恢复密钥；如果没有备份，可能无法进入系统或只能重装。\n\n"
                              + "请先确认你已经在 Microsoft 账户 / 纸质记录 / 公司管理员处拿到这台电脑的 BitLocker 恢复密钥，再继续。\n\n"
                              + "也可以先到“控制面板 → BitLocker 驱动器加密”中暂停保护后再安装。",
                    PrimaryButtonText = "我已备份恢复密钥，继续",
                    CloseButtonText = "取消",
                    DefaultButton = ContentDialogButton.Close
                };

                if (await bitlockerDialog.ShowAsync() != ContentDialogResult.Primary)
                {
                    AppendLog("用户在 BitLocker 确认处选择了取消，已停止安装。");
                    return;
                }

                _bitLockerConfirmed = true;
                options.BitLockerRiskAccepted = true;
                AppendLog("用户确认已备份 BitLocker 恢复密钥。");
            }
        }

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
            if (options.DevRiskAccepted) sb.Append(" --dev-confirmed");
            if (options.BitLockerRiskAccepted) sb.Append(" --bitlocker-confirmed");
            if (options.IsFreshInstall) sb.Append(" --install-mode fresh");
            else sb.Append(" --install-mode update");
            if (!string.IsNullOrWhiteSpace(options.BackupDir))
            {
                sb.Append(" --backup-dir ").Append(Quote(options.BackupDir!));
            }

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
            ResetEta();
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
                        if (report.Log)
                        {
                            AppendLog(report.Message);
                        }

                        StatusText.Text = report.Message;
                    }

                    if (report.Fraction is { } fraction)
                    {
                        var percent = Math.Clamp(fraction * 100, 0, 100);
                        AnimateBar(percent);
                        PercentText.Text = $"{percent:0}%";
                        SetSteps(fraction < 0.50 ? 0 : fraction < 0.60 ? 1 : fraction < 0.94 ? 2 : 3);
                        UpdateEta(fraction);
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
                EtaText.Text = string.Empty;
                SetSteps(4);
                AnimateBar(100);
                PercentText.Text = "100%";
                ShowDoneMark();
                if (result.IsDevelopment)
                {
                    StatusText.Text = result.RebootRequired
                        ? "安装完成：请重启电脑，测试模式与内核驱动才会生效。"
                        : "安装完成：内核驱动已加载。";
                }
                else
                {
                    StatusText.Text = result.CertificateInstalled
                        ? "安装完成：根证书已进系统受信任 CA，程序已就位。"
                        : "安装完成。（证书此前已存在，未重复安装）";
                }

                if (!string.IsNullOrWhiteSpace(result.Notice))
                {
                    AppendLog(result.Notice!);
                }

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
                EtaText.Text = string.Empty;
                MarkStepFailed();
                StatusText.Text = "安装未完成：" + result.Message;
                AppendLog("安装失败：" + result.Message);
                if (result.Message.Contains("denied", StringComparison.OrdinalIgnoreCase)
                    || result.Message.Contains("拒绝访问"))
                {
                    AppendLog("提示：这个位置要管理员权限。点“开始安装”同意 UAC，或把安装目录换到用户目录下。");
                }

                InstallButton.Content = "重试";
                InstallButton.IsEnabled = !_isDev || (DevConfirmCheck.IsChecked == true && !_devBlocked);
                Browse2Disable(false);
            }
        }
        catch (Exception ex)
        {
            // 包括 SetupEngine 之外任何意外，统一转成界面错误，绝不闪退
            _installing = false;
            SetBusy(false);
            SetupLog.Error("RunAsync 未处理异常", ex);
            EtaText.Text = string.Empty;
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
            InstallButton.IsEnabled = !_isDev || (DevConfirmCheck.IsChecked == true && !_devBlocked);
            Browse2Disable(false);
        }
    }

    private void Browse2Disable(bool disabled)
    {
        PathBox.IsEnabled = !disabled;
        BrowseButton.IsEnabled = !disabled;
        CertCheck.IsEnabled = !disabled && !_isDev;
        DeskCheck.IsEnabled = !disabled;
        MenuCheck.IsEnabled = !disabled;
        ShellCheck.IsEnabled = !disabled;
        DevConfirmCheck.IsEnabled = !disabled;
    }

    private void LaunchInstalled()
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(_installedExe) && File.Exists(_installedExe))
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
