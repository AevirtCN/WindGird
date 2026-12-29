using System.Text.Json;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Threading;
using ClassIsland.Core.Abstractions;
using ClassIsland.Core.Abstractions.Services.NotificationProviders;
using ClassIsland.Core.Attributes;
using ClassIsland.Core.Extensions.Registry;
using ClassIsland.Core.Models.Notification;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace WindGird.ClassIsland;

[PluginEntrance]
public class Plugin : PluginBase
{
    public override void Initialize(HostBuilderContext context, IServiceCollection services)
    {
        services.AddNotificationProvider<WindGirdNotificationProvider>();
        services.AddHostedService<WindGirdWorker>();
    }
}

/// <summary>独立后台宿主服务：不依赖 NotificationProviderBase 是否允许重写 StartAsync，兼容 SDK 2.0.0.2。</summary>
public sealed class WindGirdWorker : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        WindGirdNotificationProvider.Instance?.StartWorker();
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        return WindGirdNotificationProvider.Instance?.StopWorkerAsync(cancellationToken) ?? Task.CompletedTask;
    }
}

[NotificationProviderInfo(
    "C4E4C6E3-6B5B-4F8E-9B21-8F4C1A2D7E31",
    "WindGird 联动",
    "\uE946",
    "显示 WindGird 扫描、拦截与隔离动态，并在需要时临时隐藏 ClassIsland。")]
public sealed class WindGirdNotificationProvider : NotificationProviderBase
{
    public static WindGirdNotificationProvider? Instance { get; private set; }

    private const string PluginId = "windgird.classisland";
    private const string PluginVersion = "1.0.0.0";

    private readonly string _bridgeDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WindGird", "classisland-bridge");
    private readonly JsonSerializerOptions _json = new() { PropertyNameCaseInsensitive = true };

    private CancellationTokenSource? _cts;
    private Task? _loop;
    private long _lastSeq = -1;
    private string _lastMode = "";
    private string _lastTitle = "";
    private string _lastKind = "";
    private long _lastNotifyTick;
    private NotificationRequest? _currentRequest;
    private Avalonia.Controls.Window? _hiddenWindow;
    private bool _hiddenByUs;

    private string StatePath => Path.Combine(_bridgeDir, "state.json");
    private string HeartbeatPath => Path.Combine(_bridgeDir, "plugin.json");

    public WindGirdNotificationProvider()
    {
        Instance = this;
    }

    public void StartWorker()
    {
        if (_cts is not null) return;
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => LoopAsync(_cts.Token));
    }

    public async Task StopWorkerAsync(CancellationToken cancellationToken)
    {
        try { _cts?.Cancel(); } catch { }
        if (_loop is not null)
        {
            try { await Task.WhenAny(_loop, Task.Delay(800, cancellationToken)).ConfigureAwait(false); } catch { }
        }
        RestoreClassIsland();
        CancelCurrentNotification();
        _cts?.Dispose();
        _cts = null;
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        long lastHeartbeat = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                PollState();
                var now = Environment.TickCount64;
                if (now - lastHeartbeat >= 1000)
                {
                    lastHeartbeat = now;
                    WriteHeartbeat();
                }
            }
            catch
            {
                // 插件必须保持静默，任何 IO/序列化异常都不应打扰 ClassIsland
            }
            try { await Task.Delay(220, ct).ConfigureAwait(false); } catch { return; }
        }
    }

    private sealed class BridgeState
    {
        public long seq { get; set; }
        public bool active { get; set; }
        public string mode { get; set; } = "off";
        public string eventName { get; set; } = "";
        public string content { get; set; } = "";
        public string kind { get; set; } = "info";
        public bool sticky { get; set; }
        public long timestamp { get; set; }
    }

    private void PollState()
    {
        if (!File.Exists(StatePath)) return;
        string text;
        try
        {
            using var fs = new FileStream(StatePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(fs);
            text = reader.ReadToEnd();
        }
        catch
        {
            return;
        }
        if (string.IsNullOrWhiteSpace(text)) return;

        BridgeState? state;
        try { state = JsonSerializer.Deserialize<BridgeState>(text, _json); }
        catch { return; }
        if (state is null) return;

        var mode = (state.mode ?? "off").Trim().ToLowerInvariant();
        var seqChanged = state.seq != _lastSeq;
        var modeChanged = !string.Equals(mode, _lastMode, StringComparison.OrdinalIgnoreCase);
        if (!seqChanged && !modeChanged) return;

        var previousMode = _lastMode;
        _lastSeq = state.seq;
        _lastMode = mode;

        if (mode == "hide_ci")
        {
            if (state.active)
            {
                HideClassIsland();
            }
            else
            {
                RestoreClassIsland();
            }
            return;
        }

        if (_hiddenByUs || (_hiddenWindow is not null && !_hiddenByUs))
        {
            RestoreClassIsland();
        }

        if (mode == "use_ci" && state.active && (seqChanged || modeChanged || previousMode != "use_ci"))
        {
            var now = Environment.TickCount64;
            var urgent = state.kind is "danger" or "warning" or "error" or "warn";
            var title = state.eventName ?? "";
            if (!urgent && !modeChanged && string.Equals(title, _lastTitle, StringComparison.Ordinal) && now - _lastNotifyTick < 750)
            {
                return;
            }
            _lastTitle = title;
            _lastKind = state.kind ?? "info";
            _lastNotifyTick = now;
            ShowCiNotification(title, state.content ?? "", _lastKind);
        }
        else if (mode != "use_ci" || !state.active)
        {
            if (modeChanged || seqChanged)
            {
                CancelCurrentNotification();
            }
        }
    }

    private void ShowCiNotification(string title, string content, string kind)
    {
        if (string.IsNullOrWhiteSpace(title) && string.IsNullOrWhiteSpace(content)) return;
        var urgent = kind is "danger" or "warning" or "error" or "warn";
        var duration = urgent ? 4.2 : 2.8;
        var maskDuration = urgent ? 1.8 : 1.2;
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                CancelCurrentNotification();
                var request = new NotificationRequest
                {
                    MaskContent = NotificationContent.CreateTwoIconsMask(title, hasRightIcon: false, factory: x =>
                    {
                        x.Duration = TimeSpan.FromSeconds(maskDuration);
                        x.IsSpeechEnabled = false;
                    }),
                    OverlayContent = string.IsNullOrWhiteSpace(content)
                        ? null
                        : NotificationContent.CreateSimpleTextContent(content, factory: x =>
                        {
                            x.Duration = TimeSpan.FromSeconds(duration);
                            x.IsSpeechEnabled = false;
                        }),
                    RequestNotificationSettings =
                    {
                        IsSettingsEnabled = true,
                        IsNotificationEffectEnabled = true,
                        IsNotificationSoundEnabled = urgent,
                        IsSpeechEnabled = false,
                        IsNotificationTopmostEnabled = urgent
                    }
                };
                _currentRequest = request;
                ShowNotification(request);
            }
            catch
            {
                // 忽略单次提醒失败
            }
        });
    }

    private void CancelCurrentNotification()
    {
        var request = _currentRequest;
        _currentRequest = null;
        if (request is null) return;
        try { request.Cancel(); } catch { }
    }

    private Avalonia.Controls.Window? FindMainWindow()
    {
        if (Application.Current?.ApplicationLifetime is not IClassicDesktopStyleApplicationLifetime desktop)
        {
            return null;
        }
        foreach (var w in desktop.Windows)
        {
            var type = w.GetType();
            if (string.Equals(type.FullName, "ClassIsland.MainWindow", StringComparison.Ordinal) ||
                string.Equals(type.Name, "MainWindow", StringComparison.Ordinal) &&
                string.Equals(type.Namespace, "ClassIsland", StringComparison.Ordinal))
            {
                return w;
            }
        }
        return null;
    }

    private void HideClassIsland()
    {
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                if (_hiddenByUs) return;
                var window = FindMainWindow();
                if (window is null) return;
                _hiddenWindow = window;
                if (window.IsVisible)
                {
                    window.Hide();
                    _hiddenByUs = true;
                }
            }
            catch { }
        });
    }

    private void RestoreClassIsland()
    {
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                if (_hiddenWindow is not null && _hiddenByUs)
                {
                    _hiddenWindow.Show();
                }
            }
            catch { }
            finally
            {
                _hiddenByUs = false;
                _hiddenWindow = null;
            }
        });
    }

    private void WriteHeartbeat()
    {
        try
        {
            Directory.CreateDirectory(_bridgeDir);
            var json = JsonSerializer.Serialize(new
            {
                plugin = PluginId,
                version = PluginVersion,
                pid = Environment.ProcessId,
                timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                lastSeq = _lastSeq
            });
            var tmp = HeartbeatPath + "." + Environment.ProcessId + ".tmp";
            File.WriteAllText(tmp, json);
            File.Move(tmp, HeartbeatPath, true);
        }
        catch { }
    }
}
