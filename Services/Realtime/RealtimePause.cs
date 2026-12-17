using System;
using System.Threading;
using WindGird.UI.Services;

namespace WindGird.UI.Services.Realtime;

/// <summary>
/// 实时防护的"临时暂停"。
///
/// 为什么需要：装个驱动、解压一堆安装包、跑批处理的时候，实时防护会把每个中间文件都过一遍模型，
/// 既吵又慢。以前只能去设置页关掉、然后忘了再打开——暂停是有限时的，到点自动恢复，
/// 不会出现"以为在防护其实关了三天"的情况。
/// </summary>
public static class RealtimePause
{
    private static readonly object Gate = new();
    private static Timer? _timer;
    private static DateTime? _resumeAt;

    public static bool IsPaused
    {
        get
        {
            lock (Gate)
            {
                return _resumeAt is not null && _resumeAt > DateTime.UtcNow;
            }
        }
    }

    /// <summary>托盘菜单文案：暂停中显示剩余时间，否则显示默认动作。</summary>
    public static string MenuText
    {
        get
        {
            lock (Gate)
            {
                if (_resumeAt is null || _resumeAt <= DateTime.UtcNow)
                {
                    return "暂停实时防护 15 分钟";
                }

                var left = _resumeAt.Value - DateTime.UtcNow;
                var text = left.TotalMinutes >= 1
                    ? $"{(int)left.TotalMinutes} 分 {left.Seconds} 秒"
                    : $"{left.Seconds} 秒";
                return $"实时防护已暂停（剩 {text}）· 点此立即恢复";
            }
        }
    }

    public static void Toggle()
    {
        if (IsPaused)
        {
            Resume("用户手动恢复");
        }
        else
        {
            Pause(TimeSpan.FromMinutes(15), "用户从托盘暂停");
        }
    }

    public static void Pause(TimeSpan span, string reason)
    {
        var guard = RealtimeGuard.Instance;
        if (!guard.IsRunning)
        {
            return;
        }

        guard.Stop();

        lock (Gate)
        {
            _resumeAt = DateTime.UtcNow + span;
            _timer?.Dispose();
            _timer = new Timer(_ => Resume("暂停时间到，自动恢复"), null, span, Timeout.InfiniteTimeSpan);
        }

        var label = span.TotalMinutes >= 1
            ? $"{(int)span.TotalMinutes} 分钟"
            : $"{(int)span.TotalSeconds} 秒";

        AuditLog.Write("realtime", "paused", true, $"{reason}，{label}后自动恢复");
        TrayLifecycle.SetTooltip($"WindGird Plus · 实时防护已暂停（{label}）");
        TrayLifecycle.Balloon("实时防护已暂停", $"{label}后自动恢复，也可以从托盘菜单立即恢复。", false);
    }

    public static void Resume(string reason)
    {
        lock (Gate)
        {
            if (_resumeAt is null)
            {
                return;
            }

            _resumeAt = null;
            _timer?.Dispose();
            _timer = null;
        }

        // 用户在设置里显式关掉实时防护时，暂停到期也不该把它偷偷打开
        if (AppSettings.Current.RealtimeProtection && !RealtimeGuard.Instance.IsRunning)
        {
            RealtimeGuard.Instance.Start();
        }

        AuditLog.Write("realtime", "resumed", true, reason);
        TrayLifecycle.SetTooltip("WindGird Plus · 防护运行中");
    }
}

