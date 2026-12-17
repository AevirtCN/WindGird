using System.Text;
using System.Text.Json;
using WindGird.UI.Models;

namespace WindGird.UI.Services;

/// <summary>
/// 扫描历史：内存列表 + %LOCALAPPDATA%\WindGird\history.json 落盘。
/// MVP 之后仍然刻意不做数据库——历史最多几千条，整文件读写足够，也方便用户直接看/改。
/// </summary>
public static class HistoryStore
{
    private static readonly string Dir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WindGird");

    private static readonly string FilePath = Path.Combine(Dir, "history.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private static readonly List<HistoryEntry> Items = [];

    public static event Action? Changed;

    static HistoryStore() => Load();

    public static IReadOnlyList<HistoryEntry> All => Items;

    public static void Load()
    {
        Items.Clear();
        try
        {
            if (File.Exists(FilePath))
            {
                var json = File.ReadAllText(FilePath);
                var list = JsonSerializer.Deserialize<List<HistoryEntry>>(json, JsonOptions);
                if (list is not null)
                {
                    Items.AddRange(list);
                }
            }
        }
        catch
        {
            // 历史文件损坏不影响使用，忽略后从空列表开始（下次保存会覆盖）
        }

        Changed?.Invoke();
    }

    public static void Add(HistoryEntry entry)
    {
        Items.Insert(0, entry);

        var limit = AppSettings.Current.HistoryLimit;
        if (Items.Count > limit)
        {
            Items.RemoveRange(limit, Items.Count - limit);
        }

        Persist();
        Changed?.Invoke();
    }

    public static void Clear()
    {
        Items.Clear();
        Persist();
        Changed?.Invoke();
    }

    public static bool Remove(HistoryEntry entry)
    {
        var removed = Items.Remove(entry);
        if (removed)
        {
            Persist();
            Changed?.Invoke();
        }

        return removed;
    }

    public static int Count => Items.Count;

    public static int MaliciousCount => Items.Count(x => x.IsMalicious);

    /// <summary>导出 CSV 到 Downloads，返回完整路径。带 BOM，Excel 直接打开不乱码。</summary>
    public static string ExportCsv()
    {
        var downloads = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        Directory.CreateDirectory(downloads);

        var path = Path.Combine(downloads, $"WindGird_history_{DateTime.Now:yyyyMMdd_HHmmss}.csv");

        var sb = new StringBuilder();
        sb.AppendLine("文件名,扫描时间,结论,恶意概率,SHA-256,大小(字节),耗时(ms),完整路径");

        foreach (var item in Items)
        {
            sb.Append(Escape(item.FileName)).Append(',')
              .Append(item.ScannedAt.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss")).Append(',')
              .Append(Escape(item.VerdictText)).Append(',')
              .Append(item.Score.ToString("0.000000")).Append(',')
              .Append(Escape(item.Sha256)).Append(',')
              .Append(item.SizeBytes).Append(',')
              .Append(item.ElapsedMs).Append(',')
              .Append(Escape(item.FilePath)).AppendLine();
        }

        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));

        return path;

        static string Escape(string value) =>
            value.Contains(',') || value.Contains('"') || value.Contains('\n')
                ? $"\"{value.Replace("\"", "\"\"")}\""
                : value;
    }

    private static void Persist()
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(Items, JsonOptions));
        }
        catch
        {
            // 写盘失败（磁盘满/权限）不该让界面崩，内存里的记录仍然可用
        }
    }
}
