using System.Text;
using WindGird.UI.Services.Engine;

namespace WindGird.UI.Services.Security;

/// <summary>
/// V1.5.0 OneSync 静默病毒家族判定模型。
/// 不依赖远程查询：根据 PE 高危 API 类别、命令/字符串特征与加壳熵值给家族打分，
/// 输出最可能的家族与置信度，作为模型结论之外的补充证据（不改变原有恶意/干净判定）。
/// </summary>
public sealed class VirusFamilyResult
{
    public string Family { get; init; } = "未识别";
    public int Confidence { get; init; }
    public string Detail { get; init; } = string.Empty;
    public bool Recognized => Confidence >= 35 && Family != "未识别";
}

public static class VirusFamilyModel
{
    private sealed record FamilyRule(string Name, string Description, (string Token, int Weight)[] Signals);

    private static readonly FamilyRule[] Rules =
    {
        new("勒索软件", "加密用户文件并索要赎金", new[]
        {
            ("your files", 25), ("bitcoin", 25), ("ransom", 30), ("encrypt", 12), ("CryptEncrypt", 20),
            ("vssadmin delete shadows", 45), ("wbadmin delete", 35), (".locked", 18), ("ReadMe.txt", 4),
            ("bcdedit /set", 18), ("recover files", 25)
        }),
        new("蠕虫", "通过可移动介质或网络自我复制传播", new[]
        {
            ("autorun.inf", 35), ("CopyFile", 10), ("WNetAddConnection", 25), ("\\admin$", 25),
            ("\\ipc$", 22), ("CreateMutex", 6), ("socket", 8), ("GetDriveType", 10), ("recycler", 10)
        }),
        new("下载器", "联网拉取并执行后续载荷", new[]
        {
            ("URLDownloadToFile", 35), ("WinHttp", 18), ("InternetOpen", 18), ("InternetReadFile", 18),
            ("http://", 10), ("https://", 8), ("powershell", 10), ("-enc", 12), ("certutil", 12),
            ("bitsadmin", 18), ("download", 10)
        }),
        new("释放器", "先落地释放内嵌文件再启动", new[]
        {
            ("CreateProcess", 12), ("WriteAllBytes", 14), ("VirtualAlloc", 10), ("LoadLibrary", 8),
            ("explorer.exe", 10), ("%temp%", 16), ("GetTempPath", 12), ("MoveFileEx", 10),
            ("ResumeThread", 12), ("NtUnmapViewOfSection", 16)
        }),
        new("后门/远控", "建立远程控制或窃取输入", new[]
        {
            ("CreateRemoteThread", 28), ("SetWindowsHookEx", 22), ("GetAsyncKeyState", 30),
            ("keylog", 35), ("cmd.exe", 14), ("VirtualProtect", 8), ("socket", 10), ("connect", 8),
            ("WSASocket", 25), ("recv", 8), ("CreateProcessA", 8), ("shutdown", 8)
        }),
        new("挖矿木马", "占用显卡/CPU 算力挖矿", new[]
        {
            ("stratum+tcp", 50), ("stratum+ssl", 45), ("xmrig", 55), ("minerd", 45),
            ("monero", 35), ("wallet", 15), ("mining", 20), ("--donate-level", 45), ("nicehash", 40),
            ("randomx", 35)
        }),
        new("信息窃取", "读取浏览器凭据、剪贴板或截屏", new[]
        {
            ("Login Data", 45), ("Cookies", 14), ("Web Data", 25), ("Local State", 25),
            ("passwords", 15), ("GetClipboardData", 30), ("BitBlt", 8), ("screenshot", 22),
            ("Telegram", 14), ("discord.com/api/webhooks", 40), ("SetClipboardData", 12)
        }),
        new("广告/潜在 unwanted", "弹窗、主页劫持或捆绑推广", new[]
        {
            ("adware", 35), ("popup", 14), ("browser hijack", 30), ("hijack", 20),
            ("SearchProtect", 30), ("OpenWebPage", 10), ("homepage", 10), ("affiliate", 12)
        }),
        new("Rootkit/内核级", "隐藏自身或劫持系统内核回调", new[]
        {
            ("\\Device\\", 12), ("ZwOpenProcess", 25), ("ObRegisterCallbacks", 50), ("PsSetCreateProcessNotifyRoutine", 40),
            ("hide", 6), ("\\SystemRoot\\", 8), ("NtQuerySystemInformation", 12)
        }),
        new("通用木马", "具备多种高危行为但缺少单一家族特征", new[]
        {
            ("CreateRemoteThread", 15), ("URLDownloadToFile", 15), ("cmd.exe", 8), ("powershell", 8),
            ("VirtualAlloc", 6), ("WriteAllBytes", 6), ("RegSetValue", 8), ("RunOnce", 8)
        })
    };

    public static VirusFamilyResult Classify(byte[] data, ApiStringReport? api = null, EntropyResult? entropy = null)
    {
        if (data.Length == 0) return new VirusFamilyResult { Detail = "空文件，无法判定家族" };

        // 只取前 8MB 做字符串特征，避免大文件拖慢扫描。
        var length = Math.Min(data.Length, 8 * 1024 * 1024);
        var ascii = Encoding.ASCII.GetString(data, 0, length).ToLowerInvariant();
        var unicode = Encoding.Unicode.GetString(data, 0, Math.Min(length, 4 * 1024 * 1024)).ToLowerInvariant();
        var haystack = ascii + "\n" + unicode;

        string? bestName = null;
        var bestScore = 0;
        var matched = new List<string>();
        var bestDesc = string.Empty;

        foreach (var rule in Rules)
        {
            var score = 0;
            var hits = new List<string>();
            foreach (var (token, weight) in rule.Signals)
            {
                if (token.Length == 0) continue;
                if (haystack.Contains(token.ToLowerInvariant(), StringComparison.Ordinal))
                {
                    score += weight;
                    if (hits.Count < 4) hits.Add(token);
                }
            }
            if (hits.Count == 0) continue;

            // API 类别与熵值对家族置信度做温和加权，不让启发式盖过模型结论。
            if (api is { IsSuspicious: true }) score += Math.Min(12, api.Score / 4);
            if (entropy is { LooksPacked: true }) score += 5;

            if (score > bestScore)
            {
                bestScore = score;
                bestName = rule.Name;
                bestDesc = rule.Description;
                matched = hits;
            }
        }

        if (bestName is null || bestScore < 25)
        {
            return new VirusFamilyResult
            {
                Family = "未识别",
                Confidence = Math.Min(30, bestScore),
                Detail = bestScore > 0 ? "仅命中零散特征，家族置信度不足" : "未命中任何已知家族特征"
            };
        }

        var confidence = Math.Clamp(bestScore, 25, 97);
        return new VirusFamilyResult
        {
            Family = bestName,
            Confidence = confidence,
            Detail = $"{bestDesc}；命中特征：{string.Join("、", matched)}"
        };
    }
}
