using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using WindGird.UI.Models;
using WindGird.UI.Services;
using WindGird.UI.Services.Engine;
using WindGird.UI.Services.Sharing;

namespace WindGird.UI.Views;

/// <summary>扫描结果 / 隔离区共用的“提交样本到样本库”对话框流程。</summary>
internal static class UploadSampleHelper
{
    public static async Task UploadFindingAsync(FrameworkElement element, FindingItem item)
    {
        if (string.IsNullOrWhiteSpace(item.Sha256))
        {
            await ShowMessageAsync(element.XamlRoot, "无法上传", "这条结果没有 SHA-256，无法提交样本。");
            return;
        }

        byte[] data;
        string fileName;
        try
        {
            if (item.IsQuarantined || item.Source.AutoQuarantined || !File.Exists(item.Source.Path))
            {
                var entry = QuarantineStore.FindBySha256(item.Sha256);
                if (entry is null)
                {
                    await ShowMessageAsync(element.XamlRoot, "无法上传",
                        "原文件已不在原位置，隔离区里也没找到对应 SHA-256 的样本。\n请先在隔离区确认样本还在。");
                    return;
                }

                fileName = entry.FileName;
                data = QuarantineStore.ReadBytes(entry.Id);
            }
            else if (item.Source.InArchive)
            {
                await ShowMessageAsync(element.XamlRoot, "无法上传",
                    "这是压缩包内嵌文件，请先点“隔离并加密”，再在隔离区里上传该样本。");
                return;
            }
            else
            {
                fileName = item.FileName;
                data = await File.ReadAllBytesAsync(item.Source.Path);
            }
        }
        catch (Exception ex)
        {
            await ShowMessageAsync(element.XamlRoot, "读取样本失败", ex.Message);
            return;
        }

        var ctx = new SampleUploadContext
        {
            FileName = fileName,
            Data = data,
            Sha256 = item.Sha256,
            Verdict = item.Source.Verdict,
            Score = item.Source.Score,
            Threshold = item.Source.Threshold,
            Note = item.Source.Note,
            Tags = item.Source.Tags.ToList(),
            ModelName = item.Source.ModelName,
            SandboxVerdict = item.Source.SandboxVerdict,
            SandboxScore = item.Source.SandboxScore,
            SandboxSummary = item.Source.SandboxSummary,
            OriginalPath = item.Source.Path,
            DetectedAt = new DateTimeOffset(item.Source.Time)
        };

        await UploadCoreAsync(element.XamlRoot, ctx);
    }

    public static async Task UploadQuarantineAsync(FrameworkElement element, string quarantineId)
    {
        var entry = QuarantineStore.Entries.FirstOrDefault(e => e.Id == quarantineId);
        if (entry is null)
        {
            await ShowMessageAsync(element.XamlRoot, "无法上传", "隔离区里找不到这条记录。");
            return;
        }

        byte[] data;
        try
        {
            data = QuarantineStore.ReadBytes(entry.Id);
        }
        catch (Exception ex)
        {
            await ShowMessageAsync(element.XamlRoot, "读取样本失败", ex.Message);
            return;
        }

        var ctx = new SampleUploadContext
        {
            FileName = entry.FileName,
            Data = data,
            Sha256 = entry.Sha256,
            Verdict = "malicious",
            Score = entry.Score,
            Threshold = AppSettings.Current.MaliciousThreshold,
            Note = entry.Note,
            ModelName = AppSettings.Current.ModelId,
            SandboxVerdict = "none",
            OriginalPath = entry.OriginalPath,
            DetectedAt = entry.QuarantinedAt,
            QuarantineId = entry.Id
        };

        await UploadCoreAsync(element.XamlRoot, ctx);
    }

    private static async Task UploadCoreAsync(XamlRoot root, SampleUploadContext ctx)
    {
        var settings = AppSettings.Current;

        if (!settings.SampleUploadConsent)
        {
            var consent = new ContentDialog
            {
                XamlRoot = root,
                Title = "是否同意上传病毒样本？",
                Content = "上传会把原始样本文件与检测元数据（SHA-256、判定分数、模型、备注等）"
                          + "提交到公开仓库，并在你的仓库里创建一个 Pull Request。\n\n"
                          + "这个过程会先 fork 目标仓库 → 新建分支 → 提交样本 → 提 PR；"
                          + "样本文件本身会被原样公开，请确认你拥有处置和分享该样本的权利。",
                PrimaryButtonText = "同意并继续",
                CloseButtonText = "取消",
                DefaultButton = ContentDialogButton.Close
            };

            if (await consent.ShowAsync() != ContentDialogResult.Primary)
            {
                return;
            }

            settings.SampleUploadConsent = true;
            AppSettings.Save();
            AuditLog.Write("share", "consent", true, "accepted from upload dialog");
        }

        var providers = new List<(string Id, string Label)>();
        foreach (var id in new[] { OAuthService.GitHub, OAuthService.Gitee })
        {
            var rec = AccountStore.Get(id);
            if (rec is not null)
            {
                providers.Add((id, $"{OAuthService.ProviderName(id)} · @{rec.Login}"));
            }
        }

        if (providers.Count == 0)
        {
            await ShowMessageAsync(root, "尚未绑定账户",
                "请先到“设置 → 样本共享与账户”（或重新运行首次引导）里绑定 GitHub 或 Gitee 账户，再提交样本。");
            return;
        }

        var maxMb = Math.Clamp(settings.SampleMaxSizeMb, 1, 200);
        var sizeText = HistoryEntry.FormatSize(ctx.Data.LongLength);
        var confirmPanel = new StackPanel { Spacing = 10 };
        confirmPanel.Children.Add(new TextBlock
        {
            Text = $"文件：{SampleRepoService.Sanitize(ctx.FileName)}\n大小：{sizeText}\nSHA-256：{Short(ctx.Sha256)}\n判定：{ctx.Verdict} · {ctx.Score:0.000000}",
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12.5
        });
        confirmPanel.Children.Add(new TextBlock
        {
            Text = $"目标仓库：{BuiltinOAuthConfig.SampleRepoOwner}/{BuiltinOAuthConfig.SampleRepoName}（固定官方样本库）　·　单文件上限 {maxMb} MB",
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12
        });

        string? selectedProvider = null;
        ComboBox? providerBox = null;
        if (providers.Count > 1)
        {
            providerBox = new ComboBox
            {
                Header = "提交到哪个平台",
                ItemsSource = providers.Select(p => p.Label).ToList(),
                SelectedIndex = Math.Max(0, providers.FindIndex(p =>
                    string.Equals(p.Id, settings.PreferredUploadProvider, StringComparison.OrdinalIgnoreCase)))
            };
            confirmPanel.Children.Add(providerBox);
        }
        else
        {
            selectedProvider = providers[0].Id;
        }

        confirmPanel.Children.Add(new TextBlock
        {
            Text = "流程：检查是否已存在 → fork 仓库（如果用的是自己的仓库则跳过）→ 新建 samples/… 分支 → 提交样本与 meta.json → 向目标仓库创建 Pull Request。",
            TextWrapping = TextWrapping.Wrap,
            FontSize = 11,
            Foreground = (Brush)Application.Current.Resources["TextFillColorTertiaryBrush"]
        });

        if (ctx.Data.LongLength > maxMb * 1024L * 1024L)
        {
            await ShowMessageAsync(root, "样本超过大小上限",
                $"样本大小 {sizeText}，超过当前上限 {maxMb} MB。\n可以在“设置 → 样本共享与账户”里调大上限。");
            return;
        }

        var confirm = new ContentDialog
        {
            XamlRoot = root,
            Title = "提交样本到样本库",
            Content = confirmPanel,
            PrimaryButtonText = "开始上传",
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Close
        };

        if (await confirm.ShowAsync() != ContentDialogResult.Primary)
        {
            return;
        }

        if (providerBox is not null && providerBox.SelectedIndex >= 0)
        {
            selectedProvider = providers[providerBox.SelectedIndex].Id;
        }

        if (selectedProvider is null)
        {
            return;
        }

        var progressText = new TextBlock { Text = "正在准备上传…", TextWrapping = TextWrapping.Wrap };
        var progressPanel = new StackPanel { Spacing = 12 };
        progressPanel.Children.Add(new ProgressRing { IsActive = true, Width = 28, Height = 28 });
        progressPanel.Children.Add(progressText);

        var progressDialog = new ContentDialog
        {
            XamlRoot = root,
            Title = "正在提交样本",
            Content = progressPanel,
            CloseButtonText = null
        };

        var dialogOp = progressDialog.ShowAsync();
        await Task.Delay(120);

        SampleUploadResult? result = null;
        string? error = null;
        try
        {
            result = await SampleRepoService.UploadAsync(selectedProvider, ctx, msg =>
            {
                progressText.Text = msg;
            });
        }
        catch (Exception ex)
        {
            error = ex.Message;
            AuditLog.Write("share", "upload", false, ex.Message);
        }
        finally
        {
            try { progressDialog.Hide(); } catch { }
        }

        await Task.Delay(100);

        if (error is not null || result is null)
        {
            await ShowMessageAsync(root, "提交失败", error ?? "未知错误");
            return;
        }

        if (result.AlreadyExists)
        {
            var existing = new ContentDialog
            {
                XamlRoot = root,
                Title = "样本库里已经有这个样本",
                Content = $"目标仓库里已存在相同 SHA-256 的样本，无需重复提交。\n{result.SampleUrl}",
                PrimaryButtonText = "打开页面",
                CloseButtonText = "关闭",
                DefaultButton = ContentDialogButton.Close
            };
            if (await existing.ShowAsync() == ContentDialogResult.Primary)
            {
                OAuthService.OpenBrowser(result.SampleUrl);
            }

            return;
        }

        AuditLog.Write("share", "upload", true, $"{selectedProvider} {result.PrUrl}");
        var done = new ContentDialog
        {
            XamlRoot = root,
            Title = "已提交 Pull Request",
            Content = new TextBlock
            {
                Text = $"平台：{OAuthService.ProviderName(selectedProvider)}\n"
                       + $"分支：{result.Branch}\n"
                       + $"样本路径：{result.SamplePath}/\n\n"
                       + $"{result.PrUrl}",
                TextWrapping = TextWrapping.Wrap,
                IsTextSelectionEnabled = true
            },
            PrimaryButtonText = "打开 PR",
            CloseButtonText = "关闭",
            DefaultButton = ContentDialogButton.Primary
        };

        if (await done.ShowAsync() == ContentDialogResult.Primary)
        {
            OAuthService.OpenBrowser(result.PrUrl);
        }
    }

    private static async Task ShowMessageAsync(XamlRoot root, string title, string message)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = root,
            Title = title,
            Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true },
            CloseButtonText = "知道了"
        };
        await dialog.ShowAsync();
    }

    private static string Short(string hash) =>
        string.IsNullOrEmpty(hash) ? "(空)" : hash.Length <= 16 ? hash : hash[..16] + "…";
}