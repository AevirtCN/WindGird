namespace WindGird.UI.Services.Engine;

/// <summary>高危 API / 命令字符串检测的结果。</summary>
public sealed class ApiStringReport
{
    public bool IsSuspicious { get; init; }
    public int Score { get; init; }
    public List<string> Matched { get; init; } = [];
    public List<string> Categories { get; init; } = [];
    public List<string> Combos { get; init; } = [];

    public string Summary
    {
        get
        {
            var parts = new List<string>();
            if (Combos.Count > 0)
            {
                parts.Add("组合：" + string.Join(" / ", Combos));
            }

            if (Matched.Count > 0)
            {
                parts.Add("命中 " + string.Join("、", Matched.Take(8)) +
                          (Matched.Count > 8 ? $" 等 {Matched.Count} 项" : string.Empty));
            }

            return parts.Count == 0 ? "未发现高危 API 字符串" : string.Join("；", parts);
        }
    }
}

/// <summary>
/// 高危 API / 命令字符串静态检测：不依赖模型，直接看二进制里的导入表与字符串。
/// 模型对加壳、混淆样本容易“看不出来”，但这类样本往往仍然保留着
/// 进程注入、键盘钩子、下载执行、自启动、宏自动执行等 API 名或命令片段。
/// 注意：普通 Windows 程序也会导入 IsDebuggerPresent、CreateProcess、RegSetValueEx 等常见 API，
/// 所以这些常见项权重为 0（只参与组合判断），只有少见的高危项单独计分，避免大面积误报。
/// </summary>
public static class ApiStringAnalyzer
{
    private enum MatchMode
    {
        /// <summary>按完整字符串 token 精确匹配（大小写不敏感），用于 API 名 / 宏关键字。</summary>
        Token,

        /// <summary>在合并后的字符串文本里做子串匹配（大小写不敏感），用于命令片段。</summary>
        Substring
    }

    private sealed record Rule(string Pattern, int Weight, string Category, MatchMode Mode = MatchMode.Token);

    private static readonly Rule[] Rules =
    [
        // ---- 进程注入 / 远程线程 ----
        new("VirtualAllocEx", 3, "进程注入"),
        new("WriteProcessMemory", 4, "进程注入"),
        new("CreateRemoteThread", 5, "进程注入"),
        new("CreateRemoteThreadEx", 5, "进程注入"),
        new("NtCreateThreadEx", 3, "进程注入"),
        new("RtlCreateUserThread", 5, "进程注入"),
        new("NtUnmapViewOfSection", 3, "进程注入"),
        new("ZwUnmapViewOfSection", 3, "进程注入"),
        new("SetThreadContext", 5, "进程注入"),
        new("Wow64SetThreadContext", 5, "进程注入"),
        new("VirtualProtectEx", 2, "进程注入"),
        // 常见导入，不计分，仅参与组合判断
        new("QueueUserAPC", 0, "进程注入"),
        new("ReadProcessMemory", 0, "进程注入"),
        new("GetThreadContext", 0, "进程注入"),
        new("OpenProcess", 0, "进程注入"),
        new("VirtualProtect", 0, "进程注入"),

        // ---- 反调试 / 反沙箱 ----
        new("CheckRemoteDebuggerPresent", 2, "反调试"),
        new("sbiedll.dll", 6, "反沙箱", MatchMode.Substring),
        new("VBoxService", 5, "反沙箱"),
        new("VBoxTray", 5, "反沙箱"),
        new("vmwaretray", 5, "反沙箱"),
        new("vmtoolsd", 5, "反沙箱"),
        new("wine_get_version", 4, "反沙箱"),
        // 常见导入，不计分
        new("IsDebuggerPresent", 0, "反调试"),
        new("NtQueryInformationProcess", 0, "反调试"),
        new("NtSetInformationThread", 0, "反调试"),
        new("NtQuerySystemInformation", 0, "反调试"),
        new("OutputDebugStringA", 0, "反调试"),
        new("OutputDebugStringW", 0, "反调试"),
        new("FindWindowA", 0, "反调试"),
        new("FindWindowW", 0, "反调试"),

        // ---- 持久化 ----
        new("CreateServiceA", 2, "自启动"),
        new("CreateServiceW", 2, "自启动"),
        new("CurrentVersion\\Run", 5, "自启动", MatchMode.Substring),
        new("CurrentVersion/Run", 5, "自启动", MatchMode.Substring),
        new("schtasks", 2, "自启动", MatchMode.Substring),
        new("RegSetValueExA", 0, "自启动"),
        new("RegSetValueExW", 0, "自启动"),
        new("RegCreateKeyExA", 0, "自启动"),
        new("RegCreateKeyExW", 0, "自启动"),

        // ---- 执行 / 下载 ----
        new("WinExec", 4, "下载执行"),
        new("URLDownloadToFileA", 5, "下载执行"),
        new("URLDownloadToFileW", 5, "下载执行"),
        new("InternetOpenUrlA", 3, "下载执行"),
        new("InternetOpenUrlW", 3, "下载执行"),
        // 常见导入，不计分，仅参与组合判断
        new("ShellExecuteA", 0, "下载执行"),
        new("ShellExecuteW", 0, "下载执行"),
        new("ShellExecuteExA", 0, "下载执行"),
        new("ShellExecuteExW", 0, "下载执行"),
        new("CreateProcessA", 0, "下载执行"),
        new("CreateProcessW", 0, "下载执行"),
        new("InternetReadFile", 0, "下载执行"),
        new("InternetOpenA", 0, "下载执行"),
        new("InternetOpenW", 0, "下载执行"),
        new("InternetConnectA", 0, "网络通信"),
        new("InternetConnectW", 0, "网络通信"),
        new("WinHttpOpen", 0, "下载执行"),
        new("WinHttpSendRequest", 0, "下载执行"),
        new("WinHttpReadData", 0, "下载执行"),
        new("HttpOpenRequestA", 0, "下载执行"),
        new("HttpOpenRequestW", 0, "下载执行"),
        new("WSAStartup", 0, "网络通信"),
        new("connect", 0, "网络通信"),
        new("gethostbyname", 0, "网络通信"),

        // ---- 窃密 / 键盘记录 ----
        new("SetWindowsHookExA", 2, "窃密与加密"),
        new("SetWindowsHookExW", 2, "窃密与加密"),
        new("GetAsyncKeyState", 3, "窃密与加密"),
        new("GetClipboardData", 2, "窃密与加密"),
        // 常见导入，不计分，仅参与组合判断
        new("GetKeyboardState", 0, "窃密与加密"),
        new("CryptEncrypt", 0, "窃密与加密"),
        new("CryptGenKey", 0, "窃密与加密"),
        new("FindFirstFileA", 0, "窃密与加密"),
        new("FindFirstFileW", 0, "窃密与加密"),
        new("FindNextFileW", 0, "窃密与加密"),

        // ---- 破坏 / 勒索命令 ----
        new("vssadmin", 5, "破坏性命令", MatchMode.Substring),
        new("delete shadows", 6, "破坏性命令", MatchMode.Substring),
        new("wbadmin", 4, "破坏性命令", MatchMode.Substring),
        new("bcdedit", 3, "破坏性命令", MatchMode.Substring),
        new("cipher /w", 4, "破坏性命令", MatchMode.Substring),
        new("ransom", 3, "破坏性命令", MatchMode.Substring),

        // ---- 脚本 / 命令行片段 ----
        new("powershell", 1, "可疑命令", MatchMode.Substring),
        new("-encodedcommand", 5, "可疑命令", MatchMode.Substring),
        new("-enc ", 2, "可疑命令", MatchMode.Substring),
        new("cmd.exe /c", 2, "可疑命令", MatchMode.Substring),
        new("cmd /c", 1, "可疑命令", MatchMode.Substring),
        new("wscript.shell", 4, "可疑命令", MatchMode.Substring),
        new("scripting.filesystemobject", 4, "可疑命令", MatchMode.Substring),
        new("mshta", 3, "可疑命令", MatchMode.Substring),
        new("certutil", 3, "可疑命令", MatchMode.Substring),
        new("-urlcache", 4, "可疑命令", MatchMode.Substring),
        new("bitsadmin", 4, "可疑命令", MatchMode.Substring),
        new("downloadstring", 4, "可疑命令", MatchMode.Substring),
        new("downloadfile", 2, "可疑命令", MatchMode.Substring),
        new("invoke-expression", 3, "可疑命令", MatchMode.Substring),
        new("frombase64string", 3, "可疑命令", MatchMode.Substring),
        new("\\\\.\\physicaldrive", 4, "可疑命令", MatchMode.Substring),
        new("rundll32", 0, "可疑命令", MatchMode.Substring),
        new("regsvr32", 0, "可疑命令", MatchMode.Substring),

        // ---- Office 宏关键字 ----
        new("AutoOpen", 2, "宏特征", MatchMode.Substring),
        new("Auto_Open", 2, "宏特征", MatchMode.Substring),
        new("Document_Open", 5, "宏特征", MatchMode.Substring),
        new("Workbook_Open", 5, "宏特征", MatchMode.Substring),
        new("AutoClose", 1, "宏特征", MatchMode.Substring),
        new("Auto_Close", 1, "宏特征", MatchMode.Substring),
        new("CreateObject", 0, "宏特征", MatchMode.Substring),
        new("GetObject", 0, "宏特征", MatchMode.Substring),
        new("ADODB.Stream", 3, "宏特征", MatchMode.Substring),
        new("MSXML2.XMLHTTP", 3, "宏特征", MatchMode.Substring),
        new("XMLHTTP", 1, "宏特征", MatchMode.Substring),
        new("SaveToFile", 2, "宏特征", MatchMode.Substring),
        new("WScript.Shell", 4, "宏特征", MatchMode.Substring),
        new("Shell(", 0, "宏特征", MatchMode.Substring),
        new("Environ(", 0, "宏特征", MatchMode.Substring)
    ];

    private const int MaxScanBytes = 16 * 1024 * 1024;
    // 13 分的边界组合（如 NVIDIA 签名的 nvsvc64.dll）已被证实是误报，阈值抬到 15；
    // 真正的注入/下载链通常在 30 分以上，仍会正常命中。
    private const int Threshold = 15;

    public static ApiStringReport Analyze(ReadOnlySpan<byte> data)
    {
        var matched = new List<string>();
        var categories = new HashSet<string>();
        var matchedTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var combos = new List<string>();
        var score = 0;

        if (data.IsEmpty)
        {
            return new ApiStringReport();
        }

        var slice = data.Length > MaxScanBytes ? data[..MaxScanBytes] : data;
        ExtractStrings(slice, out var tokens, out var blobLower);

        if (tokens.Count == 0 && blobLower.Length == 0)
        {
            return new ApiStringReport();
        }

        foreach (var rule in Rules)
        {
            var hit = rule.Mode == MatchMode.Token
                ? tokens.Contains(rule.Pattern)
                : blobLower.Contains(rule.Pattern.ToLowerInvariant(), StringComparison.Ordinal);
            if (!hit)
            {
                continue;
            }

            matchedTokens.Add(rule.Pattern);
            if (rule.Weight <= 0)
            {
                continue;
            }

            matched.Add(rule.Pattern);
            categories.Add(rule.Category);
            score += rule.Weight;
        }

        // ---- 组合规则：单项 API 很常见，凑成完整攻击链才算强信号 ----
        var has = (string name) => matchedTokens.Contains(name);

        var alloc = has("VirtualAllocEx") || has("VirtualProtectEx") || has("NtUnmapViewOfSection") || has("ZwUnmapViewOfSection");
        var write = has("WriteProcessMemory");
        var thread = has("CreateRemoteThread") || has("CreateRemoteThreadEx") || has("NtCreateThreadEx") ||
                     has("RtlCreateUserThread") || has("QueueUserAPC") || has("SetThreadContext") || has("Wow64SetThreadContext");
        if (alloc && write && thread)
        {
            combos.Add("进程注入链");
            score += 10;
        }

        if ((has("SetWindowsHookExA") || has("SetWindowsHookExW")) && has("GetAsyncKeyState"))
        {
            combos.Add("键盘钩子");
            score += 8;
        }

        var download = has("URLDownloadToFileA") || has("URLDownloadToFileW") || has("InternetOpenUrlA") ||
                       has("InternetOpenUrlW") || has("InternetReadFile") || has("WinHttpOpen") || blobLower.Contains("downloadstring");
        var execute = has("CreateProcessA") || has("CreateProcessW") || has("ShellExecuteA") || has("ShellExecuteW") ||
                      has("ShellExecuteExA") || has("ShellExecuteExW") || has("WinExec");
        if (download && execute)
        {
            combos.Add("下载并执行");
            score += 8;
        }

        var autorun = blobLower.Contains("currentversion\\run") || blobLower.Contains("currentversion/run") ||
                      has("CreateServiceA") || has("CreateServiceW") || blobLower.Contains("schtasks");
        if (autorun && (has("RegSetValueExA") || has("RegSetValueExW") || has("RegCreateKeyExA") || has("RegCreateKeyExW")))
        {
            combos.Add("注册表/服务持久化");
            score += 6;
        }

        if (has("CryptEncrypt") && (has("FindFirstFileW") || has("FindFirstFileA") || has("FindNextFileW")))
        {
            combos.Add("批量加密特征");
            score += 8;
        }

        var macroAuto = has("AutoOpen") || has("Auto_Open") || has("Document_Open") || has("Workbook_Open");
        var macroExec = has("CreateObject") || has("GetObject") || has("WScript.Shell") || has("Shell(") ||
                        has("URLDownloadToFileA") || has("URLDownloadToFileW") || has("ADODB.Stream") ||
                        blobLower.Contains("powershell") || blobLower.Contains("shell(") || blobLower.Contains("wscript.shell");
        if (macroAuto && macroExec)
        {
            combos.Add("宏自动执行");
            score += 10;
        }

        if (score > 100)
        {
            score = 100;
        }

        return new ApiStringReport
        {
            Score = score,
            IsSuspicious = score >= Threshold,
            Matched = matched,
            Categories = categories.ToList(),
            Combos = combos
        };
    }

    /// <summary>把数据里的 ASCII 与 UTF-16LE 可读字符串抽出来：tokens 用于精确匹配，blob 用于子串匹配。</summary>
    private static void ExtractStrings(ReadOnlySpan<byte> data, out HashSet<string> tokens, out string blobLower)
    {
        tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sb = new System.Text.StringBuilder(Math.Min(data.Length, 4 * 1024 * 1024));

        // ASCII
        var start = -1;
        var len = data.Length;
        for (var i = 0; i <= len; i++)
        {
            var b = i < len ? data[i] : (byte)0;
            var printable = b >= 0x20 && b <= 0x7E;
            if (printable)
            {
                if (start < 0)
                {
                    start = i;
                }
            }
            else if (start >= 0)
            {
                var n = i - start;
                if (n >= 4)
                {
                    var s = System.Text.Encoding.ASCII.GetString(data.Slice(start, Math.Min(n, 512)));
                    tokens.Add(s.Trim());
                    if (n <= 256)
                    {
                        sb.Append(s).Append('\n');
                    }
                }

                start = -1;
            }
        }

        // UTF-16LE（遇到非 ASCII 高字节为 0 的可打印字符序列）
        start = -1;
        for (var i = 0; i + 1 < len; i += 2)
        {
            var lo = data[i];
            var hi = data[i + 1];
            var ok = hi == 0 && lo >= 0x20 && lo <= 0x7E;
            if (ok)
            {
                if (start < 0)
                {
                    start = i;
                }
            }
            else if (start >= 0)
            {
                var n = (i - start) / 2;
                if (n >= 4)
                {
                    var chars = new char[n];
                    for (var k = 0; k < n; k++)
                    {
                        chars[k] = (char)data[start + k * 2];
                    }

                    var s = new string(chars);
                    tokens.Add(s.Trim());
                    if (n <= 256)
                    {
                        sb.Append(s).Append('\n');
                    }
                }

                start = -1;
            }
        }

        blobLower = sb.ToString().ToLowerInvariant();
    }
}