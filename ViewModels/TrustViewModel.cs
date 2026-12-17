using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;
using WindGird.UI.Models;
using WindGird.UI.Services;

namespace WindGird.UI.ViewModels;

public sealed partial class TrustViewModel : ObservableObject
{
    public ObservableCollection<TrustEntry> Entries { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    private TrustEntry? selected;

    [ObservableProperty]
    private string summaryText = "共 0 条信任记录";

    [ObservableProperty]
    private string statusText = string.Empty;

    [ObservableProperty]
    private bool hasStatus;

    [ObservableProperty]
    private bool statusIsError;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EmptyVisibility))]
    [NotifyPropertyChangedFor(nameof(ListVisibility))]
    private bool isEmpty = true;

    public bool HasSelection => Selected is not null;

    public Visibility EmptyVisibility => IsEmpty ? Visibility.Visible : Visibility.Collapsed;

    public Visibility ListVisibility => IsEmpty ? Visibility.Collapsed : Visibility.Visible;

    public TrustViewModel() => Reload();

    public void Reload()
    {
        Entries.Clear();
        foreach (var e in TrustStore.Entries)
        {
            Entries.Add(e);
        }

        IsEmpty = Entries.Count == 0;
        SummaryText = Entries.Count == 0 ? "共 0 条信任记录" : $"共 {Entries.Count} 条信任记录";
    }

    public void ShowStatus(string message, bool error)
    {
        StatusText = message;
        StatusIsError = error;
        HasStatus = true;
    }
}