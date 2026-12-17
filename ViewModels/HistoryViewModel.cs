using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;
using WindGird.UI.Models;
using WindGird.UI.Services;

namespace WindGird.UI.ViewModels;

public sealed partial class HistoryViewModel : ObservableObject
{
    public ObservableCollection<HistoryEntry> Entries { get; } = [];

    [ObservableProperty]
    private string summaryText = "暂无扫描记录";

    [ObservableProperty]
    private Visibility emptyVisibility = Visibility.Visible;

    [ObservableProperty]
    private bool hasEntries;

    [ObservableProperty]
    private bool hasStatus;

    [ObservableProperty]
    private string statusMessage = string.Empty;

    public HistoryViewModel()
    {
        HistoryStore.Changed += Reload;
        Reload();
    }

    /// <summary>页面卸载时调用，避免来回导航累积事件订阅。</summary>
    public void Detach() => HistoryStore.Changed -= Reload;

    public void Reload()
    {
        Entries.Clear();
        foreach (var item in HistoryStore.All)
        {
            Entries.Add(item);
        }

        SummaryText = HistoryStore.Count == 0
            ? "暂无扫描记录"
            : $"共 {HistoryStore.Count} 条　·　恶意 {HistoryStore.MaliciousCount} 条　·　上限 {AppSettings.Current.HistoryLimit} 条";

        EmptyVisibility = HistoryStore.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        HasEntries = HistoryStore.Count > 0;
    }

    public void ClearAll() => HistoryStore.Clear();

    public void Remove(HistoryEntry entry) => HistoryStore.Remove(entry);

    public string Export() => HistoryStore.ExportCsv();

    public void ShowStatus(string message)
    {
        StatusMessage = message;
        HasStatus = true;
    }
}
