using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;
using WindGird.UI.Models;
using WindGird.UI.Services;

namespace WindGird.UI.ViewModels;

public sealed partial class QuarantineViewModel : ObservableObject
{
    public ObservableCollection<QuarantineEntry> Entries { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    private QuarantineEntry? selected;

    [ObservableProperty]
    private string summaryText = "共 0 个文件";

    [ObservableProperty]
    private string statusText = string.Empty;

    [ObservableProperty]
    private bool hasStatus;

    [ObservableProperty]
    private bool statusIsError;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EmptyVisibility))]
    [NotifyPropertyChangedFor(nameof(ListVisibility))]
    [NotifyPropertyChangedFor(nameof(HasEntries))]
    private bool isEmpty = true;

    public bool HasEntries => !IsEmpty;

    public bool HasSelection => Selected is not null;

    public Visibility EmptyVisibility => IsEmpty ? Visibility.Visible : Visibility.Collapsed;

    public Visibility ListVisibility => IsEmpty ? Visibility.Collapsed : Visibility.Visible;

    public QuarantineViewModel() => Reload();

    public void Reload()
    {
        Entries.Clear();
        foreach (var e in QuarantineStore.Entries)
        {
            Entries.Add(e);
        }

        IsEmpty = Entries.Count == 0;
        var total = Entries.Sum(e => e.SizeBytes);
        SummaryText = Entries.Count == 0
            ? "共 0 个文件"
            : $"共 {Entries.Count} 个文件　·　占用 {HistoryEntry.FormatSize(total)}";
    }

    public void ShowStatus(string message, bool error)
    {
        StatusText = message;
        StatusIsError = error;
        HasStatus = true;
    }
}