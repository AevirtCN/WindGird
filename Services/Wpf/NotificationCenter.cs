using Microsoft.UI.Dispatching;
using WindGird.UI.Views;

namespace WindGird.UI.Services.Wpf;

public enum NotificationCategory
{
    Prompt = 0,
    Block = 1,
    Quarantine = 2,
    Scan = 3,
    System = 4,
}

public enum NotificationKind
{
    Info = 0,
    Warning = 1,
    Danger = 2,
    Clean = 3,
}

public sealed class AppNotification
{
    public string Id { get; } = Guid.NewGuid().ToString("N");
    public NotificationCategory Category { get; init; }
    public NotificationKind Kind { get; init; }
    public string Title { get; init; } = "";
    public string Body { get; init; } = "";
    public string? ActionText { get; init; }
    public Action? Action { get; init; }
    public string? SecondaryText { get; init; }
    public Action? SecondaryAction { get; init; }
    public Action? ClosedWithoutChoice { get; init; }
    public double LifeSeconds { get; init; } = 6.5;
    public DateTime CreatedUtc { get; } = DateTime.UtcNow;
    public DateTime ExpiresAtUtc { get; set; }
    public bool ChoiceMade { get; set; }
}

public sealed class NotificationGroup
{
    public NotificationCategory Category { get; }
    public List<AppNotification> Items { get; } = new();
    public AppNotification? Top => Items.Count > 0 ? Items[0] : null;

    public NotificationGroup(NotificationCategory category)
    {
        Category = category;
    }
}

public sealed class NotificationRequest
{
    public string Title { get; init; } = "";
    public string Body { get; init; } = "";
    public NotificationKind Kind { get; init; } = NotificationKind.Info;
    public NotificationCategory? Category { get; init; }
    public string? ActionText { get; init; }
    public Action? Action { get; init; }
    public string? SecondaryText { get; init; }
    public Action? SecondaryAction { get; init; }
    public double AutoDismissSeconds { get; init; } = 6.5;
    public Action? ClosedWithoutChoice { get; init; }
}

/// <summary>
/// 统一通知中心：所有提示按类别归组到一个右下角液态玻璃堆叠窗，不再为每条通知新建窗口。
/// 每类只保留一个堆叠卡片，左上角数字角标表示该类当前事件数，超过上限自动淘汰最旧项。
/// </summary>
public static class NotificationCenter
{
    private const int MaxPerGroup = 24;
    private const double PromptLifeSeconds = 15;

    private static readonly Dictionary<NotificationCategory, NotificationGroup> Groups = new();
    private static readonly object Gate = new();
    private static NotificationStackWindow? _window;
    private static DispatcherQueueTimer? _timer;

    public static int ActiveCount
    {
        get
        {
            lock (Gate)
            {
                return Groups.Values.Sum(g => g.Items.Count);
            }
        }
    }

    public static void Show(NotificationRequest req)
    {
        if (req is null) return;
        var title = req.Title ?? "";
        var body = req.Body ?? "";
        var kind = req.Kind;
        var category = req.Category ?? InferCategory(title, body, req);
        var life = category == NotificationCategory.Prompt
            ? Math.Max(PromptLifeSeconds, req.AutoDismissSeconds <= 0 ? PromptLifeSeconds : req.AutoDismissSeconds)
            : Math.Max(2.5, req.AutoDismissSeconds <= 0 ? 6.5 : req.AutoDismissSeconds);

        var now = DateTime.UtcNow;
        NotificationGroup? group;
        bool createdGroup = false;
        AppNotification? createdItem = null;
        bool merged = false;

        lock (Gate)
        {
            // 完全相同内容短时间内重复到达时合并刷新，避免“1039 个文件”类提示连续计数。
            if ((category is not NotificationCategory.Prompt and not NotificationCategory.Quarantine) &&
                Groups.TryGetValue(category, out var existing) && existing.Top is { } top &&
                (now - top.CreatedUtc).TotalSeconds < 2.5 &&
                top.Title == title && top.Body == body && top.Kind == kind)
            {
                top.ExpiresAtUtc = now.AddSeconds(life);
                group = existing;
                merged = true;
            }
            else
            {
                if (!Groups.TryGetValue(category, out group))
                {
                    group = new NotificationGroup(category);
                    Groups[category] = group;
                    createdGroup = true;
                }

                createdItem = new AppNotification
                {
                    Category = category,
                    Kind = kind,
                    Title = title,
                    Body = body,
                    ActionText = req.ActionText,
                    Action = req.Action,
                    SecondaryText = req.SecondaryText,
                    SecondaryAction = req.SecondaryAction,
                    ClosedWithoutChoice = req.ClosedWithoutChoice,
                    LifeSeconds = life,
                    ExpiresAtUtc = now.AddSeconds(life),
                };
                group.Items.Insert(0, createdItem);
                while (group.Items.Count > MaxPerGroup)
                {
                    group.Items.RemoveAt(group.Items.Count - 1);
                }
            }
        }

        EnsureWindow();
        _window?.OnItemsChanged(group!, createdItem, createdGroup, merged, removed: false);
        EnsureTimer();

        // 顶部流体云：拦截/隔离/扫描等动态事件显示简要内容；扫描进度由 ScanViewModel 单独推送。
        if (category == NotificationCategory.Block)
        {
            FluidCloudService.Update("拦截", Shorten(title, 26), "danger", sticky: false);
        }
        else if (category == NotificationCategory.Quarantine)
        {
            FluidCloudService.Update("隔离", Shorten(string.IsNullOrWhiteSpace(body) ? title : body, 26), "danger", sticky: false);
        }
    }

    public static void Choose(AppNotification item, bool primary)
    {
        if (item.ChoiceMade) return;
        item.ChoiceMade = true;
        var action = primary ? item.Action : item.SecondaryAction;
        RemoveItem(item);
        try { action?.Invoke(); } catch { }
    }

    public static void InvokeAction(AppNotification item)
    {
        if (item.ChoiceMade) return;
        item.ChoiceMade = true;
        var action = item.Action;
        RemoveItem(item);
        try { action?.Invoke(); } catch { }
    }

    private static void EnsureWindow()
    {
        if (_window is not null) return;
        _window = new NotificationStackWindow();
        _window.HideRequested += () =>
        {
            try { _window?.HideWindow(); } catch { }
        };
    }

    private static void EnsureTimer()
    {
        if (_timer is not null) return;
        var dispatcher = App.MainWindow?.DispatcherQueue;
        if (dispatcher is null) return;
        _timer = dispatcher.CreateTimer();
        _timer.Interval = TimeSpan.FromMilliseconds(200);
        _timer.Tick += (_, _) => SweepExpired();
        _timer.Start();
    }

    private static void SweepExpired()
    {
        var now = DateTime.UtcNow;
        var changed = new List<(NotificationGroup group, bool empty)>();
        var callbacks = new List<Action>();
        lock (Gate)
        {
            foreach (var group in Groups.Values.ToList())
            {
                var expired = group.Items.Where(i => i.ExpiresAtUtc <= now).ToList();
                if (expired.Count == 0) continue;
                foreach (var item in expired)
                {
                    group.Items.Remove(item);
                    if (item.Category == NotificationCategory.Prompt && !item.ChoiceMade)
                    {
                        item.ChoiceMade = true;
                        if (item.ClosedWithoutChoice is { } cb) callbacks.Add(cb);
                    }
                }

                changed.Add((group, group.Items.Count == 0));
                if (group.Items.Count == 0)
                {
                    Groups.Remove(group.Category);
                }
            }
        }

        foreach (var (group, empty) in changed)
        {
            _window?.OnItemsChanged(group, null, created: false, merged: false, removed: true, groupNowEmpty: empty);
        }

        foreach (var cb in callbacks)
        {
            try { cb(); } catch { }
        }
    }

    private static void RemoveItem(AppNotification item)
    {
        NotificationGroup? group = null;
        var empty = false;
        lock (Gate)
        {
            if (Groups.TryGetValue(item.Category, out group))
            {
                group.Items.Remove(item);
                if (group.Items.Count == 0)
                {
                    Groups.Remove(item.Category);
                    empty = true;
                }
            }
        }
        if (group is not null)
        {
            _window?.OnItemsChanged(group, null, created: false, merged: false, removed: true, groupNowEmpty: empty);
        }
    }

    public static NotificationCategory InferCategory(string title, string body, NotificationRequest? req = null)
    {
        if (req is not null && req.SecondaryAction is not null && req.ClosedWithoutChoice is not null)
        {
            return NotificationCategory.Prompt;
        }

        var text = title + " " + body;
        if (title.Contains("隔离", StringComparison.OrdinalIgnoreCase) ||
            title.Contains("可疑程序", StringComparison.OrdinalIgnoreCase) ||
            title.Contains("恶意下载", StringComparison.OrdinalIgnoreCase))
        {
            return NotificationCategory.Quarantine;
        }
        if (title.Contains("阻止", StringComparison.OrdinalIgnoreCase) ||
            title.Contains("拦截", StringComparison.OrdinalIgnoreCase) ||
            title.Contains("删除", StringComparison.OrdinalIgnoreCase) ||
            title.Contains("防护", StringComparison.OrdinalIgnoreCase) ||
            title.Contains("恢复", StringComparison.OrdinalIgnoreCase))
        {
            return NotificationCategory.Block;
        }
        if (title.Contains("扫描", StringComparison.OrdinalIgnoreCase))
        {
            return NotificationCategory.Scan;
        }
        return NotificationCategory.System;
    }

    public static NotificationKind ParseKind(string? kind) => kind?.ToLowerInvariant() switch
    {
        "danger" or "malicious" or "error" => NotificationKind.Danger,
        "warning" or "warn" => NotificationKind.Warning,
        "clean" or "success" => NotificationKind.Clean,
        _ => NotificationKind.Info,
    };

    private static string Shorten(string text, int max)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        text = text.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return text.Length <= max ? text : text[..Math.Max(1, max - 1)] + "…";
    }
}