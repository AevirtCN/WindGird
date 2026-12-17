using System.Buffers.Binary;
using System.Security.Cryptography;

namespace WindGird.UI.Services.Engine;

public sealed class OverlayReport
{
    public string FileKind { get; set; } = string.Empty;

    /// <summary>文件本体按格式规则应在哪里结束。</summary>
    public long LogicalEnd { get; set; }

    public bool HasOverlay { get; set; }
    public long OverlayOffset { get; set; }
    public long OverlaySize { get; set; }
    public double OverlayEntropy { get; set; }

    /// <summary>叠加区里发现的可执行文件（相对文件起点的偏移）。</summary>
    public int EmbeddedPeOffset { get; set; } = -1;
    public int EmbeddedPeSize { get; set; }
    public string EmbeddedPeSha256 { get; set; } = string.Empty;

    public bool MacroEnabled { get; set; }
    public string MacroDetail { get; set; } = string.Empty;

    public bool HasActivePdfContent { get; set; }
    public string PdfFlags { get; set; } = string.Empty;

    /// <summary>叠加 / 宏 / PDF 主动内容是否达到“需要报告给用户”的程度。</summary>
    public bool IsSuspicious =>
        EmbeddedPeOffset >= 0 || MacroEnabled || HasActivePdfContent ||
        (HasOverlay && OverlaySize >= 4096) ||
        (HasOverlay && OverlaySize >= 512 && OverlayEntropy >= 7.3);

    public List<string> Tags()
    {
        var tags = new List<string>();
        if (HasOverlay)
        {
            tags.Add($"尾部附加 {FormatSize(OverlaySize)}");
            if (OverlaySize >= 512)
            {
                tags.Add($"叠加熵 {OverlayEntropy:0.00}");
            }
        }

        if (EmbeddedPeOffset >= 0)
        {
            tags.Add($"内嵌 PE @0x{EmbeddedPeOffset:X}");
        }

        if (MacroEnabled)
        {
            tags.Add("宏文档");
        }

        if (HasActivePdfContent)
        {
            tags.Add("PDF 主动内容");
        }

        return tags;
    }

    public string Describe()
    {
        var parts = new List<string>();
        if (!string.IsNullOrEmpty(FileKind))
        {
            parts.Add(FileKind);
        }

        if (HasOverlay)
        {
            parts.Add($"按格式应在 {LogicalEnd} 字节处结束，后面多出 {FormatSize(OverlaySize)} 附加数据（熵 {OverlayEntropy:0.00}）");
        }
        else if (LogicalEnd > 0)
        {
            parts.Add("未发现尾部附加数据");
        }

        if (EmbeddedPeOffset >= 0)
        {
            parts.Add($"附加数据里藏着一个可执行文件（偏移 0x{EmbeddedPeOffset:X}，{FormatSize(EmbeddedPeSize)}）——正常图片 / 文档不会带这个");
        }

        if (MacroEnabled)
        {
            parts.Add(string.IsNullOrEmpty(MacroDetail) ? "检测到 VBA 宏工程" : MacroDetail);
        }

        if (HasActivePdfContent)
        {
            parts.Add($"PDF 内含主动内容标记：{PdfFlags}");
        }

        return string.Join("；", parts);
    }

    private static string FormatSize(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:0.0} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / 1024.0 / 1024.0:0.0} MB";
        return $"{bytes / 1024.0 / 1024.0 / 1024.0:0.00} GB";
    }
}

/// <summary>
/// 数据叠加扫描：图片 / PDF / Office 文档在逻辑结束标记之后追加的数据，
/// 以及叠加区里藏着的 PE 可执行文件、宏工程、PDF 主动内容。
/// 传统杀软按扩展名只看文件头，很容易被“一张正常图片 + 尾部拼接 EXE”绕过。
/// </summary>
public static class OverlayAnalyzer
{
    public static readonly string[] SupportedExtensions =
    [
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp",
        ".pdf",
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm",
        ".rtf"
    ];

    public static bool IsSupported(string ext) =>
        SupportedExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase);

    public static OverlayReport Analyze(byte[] data, string fileName)
    {
        var ext = Path.GetExtension(fileName).ToLowerInvariant();
        var report = new OverlayReport();

        var logicalEnd = FindLogicalEnd(data, ext, out var kind);
        report.FileKind = kind;
        report.LogicalEnd = logicalEnd < 0 ? 0 : logicalEnd;

        if (logicalEnd > 0 && logicalEnd < data.Length)
        {
            var overlay = data.AsSpan((int)logicalEnd);
            report.HasOverlay = true;
            report.OverlayOffset = logicalEnd;
            report.OverlaySize = overlay.Length;
            report.OverlayEntropy = EntropyAnalyzer.Shannon(overlay);
        }

        // 1) 叠加区里找 PE（最常见的“图片/PDF 叠加木马”）
        var searchStart = report.HasOverlay ? (int)Math.Min(report.OverlayOffset, int.MaxValue) : 0;
        if (report.HasOverlay)
        {
            var peOffset = FindEmbeddedPe(data.AsSpan(), searchStart);
            if (peOffset >= 0)
            {
                report.EmbeddedPeOffset = peOffset;
                report.EmbeddedPeSize = data.Length - peOffset;
                try
                {
                    report.EmbeddedPeSha256 = Convert.ToHexString(SHA256.HashData(data.AsSpan(peOffset))).ToLowerInvariant();
                }
                catch
                {
                    // 哈希失败不影响检出
                }
            }
        }
        else if (data.Length <= 16 * 1024 * 1024 && !IsPeLlike(data))
        {
            // 没有“末尾多出数据”但对小文件也查一遍，防止 PE 被塞进元数据区
            var peOffset = FindEmbeddedPe(data.AsSpan(), 0);
            if (peOffset > 0)
            {
                report.EmbeddedPeOffset = peOffset;
                report.EmbeddedPeSize = data.Length - peOffset;
                try
                {
                    report.EmbeddedPeSha256 = Convert.ToHexString(SHA256.HashData(data.AsSpan(peOffset))).ToLowerInvariant();
                }
                catch
                {
                    // ignore
                }
            }
        }

        // 2) 宏文档检测（Word / Excel / PPT）
        AnalyzeMacro(data, ext, report);

        // 3) PDF 主动内容
        if (ext == ".pdf")
        {
            AnalyzePdf(data, report);
        }

        return report;
    }

    private static bool IsPeLlike(byte[] data) => data.Length > 0x40 && data[0] == (byte)'M' && data[1] == (byte)'Z';

    // ================= 逻辑结尾 =================

    private static long FindLogicalEnd(byte[] data, string ext, out string kind)
    {
        kind = string.Empty;
        if (data.Length < 8)
        {
            return -1;
        }

        switch (ext)
        {
            case ".jpg":
            case ".jpeg":
            {
                kind = "JPEG 图片";
                var idx = FindJpegEnd(data);
                return idx >= 0 ? idx : -1;
            }
            case ".png":
            {
                kind = "PNG 图片";
                var idx = LastIndexOf(data, "IEND"u8);
                return idx >= 0 ? idx + 8 : -1; // IEND + CRC(4)
            }
            case ".gif":
            {
                kind = "GIF 图片";
                for (var i = data.Length - 1; i >= 0; i--)
                {
                    if (data[i] == 0x3B)
                    {
                        return i + 1;
                    }
                }

                return -1;
            }
            case ".bmp":
            {
                kind = "BMP 图片";
                if (data[0] == 'B' && data[1] == 'M')
                {
                    var size = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(2, 4));
                    if (size > 0 && size <= data.Length)
                    {
                        return size;
                    }
                }

                return -1;
            }
            case ".webp":
            {
                kind = "WebP 图片";
                if (data.Length >= 12 && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' && data[3] == 'F')
                {
                    var size = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4, 4));
                    var end = (long)size + 8;
                    if (end <= data.Length)
                    {
                        return end;
                    }
                }

                return -1;
            }
            case ".pdf":
            {
                kind = "PDF 文档";
                var idx = LastIndexOf(data, "%%EOF"u8);
                if (idx < 0)
                {
                    return -1;
                }

                var end = idx + 5;
                // 允许 %%EOF 后跟一到两个换行
                while (end < data.Length && (data[end] == '\r' || data[end] == '\n') && end - idx < 9)
                {
                    end++;
                }

                return end;
            }
            case ".doc" or ".xls" or ".ppt" or ".docx" or ".xlsx" or ".pptx" or ".docm" or ".xlsm" or ".pptm":
            {
                kind = "Office 文档";
                // OOXML（zip 容器）以 EOCD 结尾
                if (data[0] == 'P' && data[1] == 'K')
                {
                    var pos = FindEocd(data);
                    if (pos >= 0)
                    {
                        var commentLen = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pos + 20, 2));
                        var end = (long)pos + 22 + commentLen;
                        if (end <= data.Length)
                        {
                            return end;
                        }
                    }

                    return -1;
                }

                // 老式 OLE 复合文档：没有固定结束标记，按声明无法判断尾部叠加，返回 -1 跳过尾部判断，但宏检测照做
                return -1;
            }
            case ".rtf":
            {
                kind = "RTF 文档";
                return -1;
            }
            default:
                return -1;
        }
    }

    /// <summary>
    /// 按 JPEG 标记结构找到真正的 EOI（FF D9）结束位置。
    /// 不能直接找最后一个 FF D9：尾部拼接的 EXE 里也可能恰好出现这俩字节。
    /// </summary>
    private static int FindJpegEnd(byte[] data)
    {
        if (data.Length < 4 || data[0] != 0xFF || data[1] != 0xD8)
        {
            return -1;
        }

        var pos = 2;
        while (pos + 1 < data.Length)
        {
            // 跳过填充 0xFF
            if (data[pos] != 0xFF)
            {
                pos++;
                continue;
            }

            var marker = data[pos + 1];
            if (marker == 0xFF)
            {
                pos++;
                continue;
            }

            if (marker == 0xD9)
            {
                return pos + 2;
            }

            if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7))
            {
                pos += 2;
                continue;
            }

            if (pos + 4 > data.Length)
            {
                return -1;
            }

            var segLen = (data[pos + 2] << 8) | data[pos + 3];
            if (segLen < 2)
            {
                return -1;
            }

            pos += 2 + segLen;

            if (marker == 0xDA)
            {
                // SOS 之后是熵编码数据：FF00 是字节填充，FFD0-D7 是重启标记，其余 FFxx 是下一个标记
                while (pos + 1 < data.Length)
                {
                    if (data[pos] == 0xFF)
                    {
                        var next = data[pos + 1];
                        if (next == 0x00 || (next >= 0xD0 && next <= 0xD7))
                        {
                            pos += 2;
                            continue;
                        }

                        break;
                    }

                    pos++;
                }
            }
        }

        return -1;
    }

    private static int FindEocd(byte[] data)
    {
        // EOCD 签名 PK\x05\x06，从尾部往前找（注释最长 64K）
        var min = Math.Max(0, data.Length - 22 - 65535);
        for (var i = data.Length - 22; i >= min; i--)
        {
            if (data[i] == 0x50 && data[i + 1] == 0x4B && data[i + 2] == 0x05 && data[i + 3] == 0x06)
            {
                return i;
            }
        }

        return -1;
    }

    // ================= 宏 =================

    private static void AnalyzeMacro(byte[] data, string ext, OverlayReport report)
    {
        if (ext is ".docm" or ".xlsm" or ".pptm")
        {
            report.MacroEnabled = true;
            report.MacroDetail = $"文件扩展名 {ext} 表示这是启用宏的 Office 文档";
            return;
        }

        if (ext is not (".doc" or ".xls" or ".ppt" or ".docx" or ".xlsx" or ".pptx"))
        {
            return;
        }

        // docx/xlsx/pptx/xlsm 等 zip 包里带 vbaProject.bin 就是带宏
        if (ContainsAscii(data, "vbaProject.bin"))
        {
            report.MacroEnabled = true;
            report.MacroDetail = "文档包内含 vbaProject.bin（VBA 宏工程）";
            return;
        }

        // 老式 OLE 文档：VBA 存储名以 UTF-16LE 或 ASCII 出现在目录里
        if (ContainsAscii(data, "_VBA_PROJECT") ||
            ContainsUtf16Le(data, "VBA") ||
            ContainsAscii(data, "Macros/VBA") ||
            ContainsUtf16Le(data, "Macros"))
        {
            report.MacroEnabled = true;
            report.MacroDetail = "老式 Office 文档内含 VBA 宏存储";
        }
    }

    // ================= PDF =================

    private static void AnalyzePdf(byte[] data, OverlayReport report)
    {
        var flags = new List<string>();
        if (ContainsAscii(data, "/JavaScript") || ContainsAscii(data, "/JS "))
        {
            flags.Add("/JavaScript");
        }

        if (ContainsAscii(data, "/EmbeddedFile") || ContainsAscii(data, "/Filespec"))
        {
            flags.Add("/EmbeddedFile");
        }

        if (ContainsAscii(data, "/Launch"))
        {
            flags.Add("/Launch");
        }

        if (ContainsAscii(data, "/OpenAction"))
        {
            flags.Add("/OpenAction");
        }

        if (flags.Count > 0)
        {
            report.HasActivePdfContent = true;
            report.PdfFlags = string.Join(" / ", flags);
        }
    }

    // ================= 内嵌 PE =================

    /// <summary>从 start 开始找第一个结构合法的 PE 映像（MZ + e_lfanew 指向 PE\0\0）。</summary>
    private static int FindEmbeddedPe(ReadOnlySpan<byte> data, int start)
    {
        start = Math.Max(0, start);
        for (var i = start; i + 0x40 < data.Length; i++)
        {
            if (data[i] != (byte)'M' || data[i + 1] != (byte)'Z')
            {
                continue;
            }

            if (i + 0x40 > data.Length)
            {
                break;
            }

            var peOff = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(i + 0x3C, 4));
            if (peOff < 0x40 || peOff > 0x2000 || i + peOff + 0x18 > data.Length)
            {
                continue;
            }

            var p = i + peOff;
            if (data[p] == (byte)'P' && data[p + 1] == (byte)'E' && data[p + 2] == 0 && data[p + 3] == 0)
            {
                // 再校验下可选头魔数是不是 PE32 / PE32+，避免随机字节误报
                var optMagic = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(p + 0x18, 2));
                if (optMagic == 0x10B || optMagic == 0x20B)
                {
                    return i;
                }
            }
        }

        return -1;
    }

    // ================= 字节搜索 =================

    private static int LastIndexOf(ReadOnlySpan<byte> data, ReadOnlySpan<byte> pattern)
    {
        for (var i = data.Length - pattern.Length; i >= 0; i--)
        {
            if (data.Slice(i, pattern.Length).SequenceEqual(pattern))
            {
                return i;
            }
        }

        return -1;
    }

    private static bool ContainsAscii(ReadOnlySpan<byte> data, string text)
    {
        Span<byte> buf = stackalloc byte[64];
        var n = System.Text.Encoding.ASCII.GetBytes(text, buf);
        return data.IndexOf(buf[..n]) >= 0;
    }

    private static bool ContainsUtf16Le(ReadOnlySpan<byte> data, string text)
    {
        Span<byte> buf = stackalloc byte[128];
        var n = System.Text.Encoding.Unicode.GetBytes(text, buf);
        return data.IndexOf(buf[..n]) >= 0;
    }
}