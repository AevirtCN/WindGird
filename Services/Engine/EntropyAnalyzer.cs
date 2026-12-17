using System.Buffers.Binary;

namespace WindGird.UI.Services.Engine;

public sealed class EntropyResult
{
    /// <summary>整段数据的香农熵（0 ~ 8 bit/byte）。</summary>
    public double Overall { get; init; }

    /// <summary>滑动窗口里的最高局部熵。</summary>
    public double MaxWindow { get; init; }

    /// <summary>局部熵 ≥ 7.5 的窗口数。</summary>
    public int HighWindows { get; init; }

    public int Windows { get; init; }

    /// <summary>高熵窗口占比超过 30% 且整体熵 ≥ 7.2 时，认为很像加密/压缩载荷。</summary>
    public bool LooksPacked => Overall >= 7.2 && Windows > 0 && HighWindows >= Windows * 0.3;

    public string Summary => $"熵 {Overall:0.00}" + (MaxWindow > Overall + 0.05 ? $"（局部峰值 {MaxWindow:0.00}）" : string.Empty);
}

public static class EntropyAnalyzer
{
    /// <summary>计算字节序列的香农熵。数据量超过 4 MB 时等距抽样，避免全盘扫描被大文件拖慢。</summary>
    public static double Shannon(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0;
        }

        Span<long> counts = stackalloc long[256];
        if (data.Length <= 4 * 1024 * 1024)
        {
            for (var i = 0; i < data.Length; i++)
            {
                counts[data[i]]++;
            }

            return Finish(counts, data.Length);
        }

        const int samples = 1024 * 1024;
        var step = data.Length / samples;
        long total = 0;
        for (var i = 0; i < data.Length; i += step)
        {
            counts[data[i]]++;
            total++;
        }

        return Finish(counts, total);
    }

    private static double Finish(ReadOnlySpan<long> counts, long total)
    {
        if (total <= 0)
        {
            return 0;
        }

        double entropy = 0;
        double inv = 1.0 / total;
        for (var i = 0; i < 256; i++)
        {
            var c = counts[i];
            if (c == 0)
            {
                continue;
            }

            var p = c * inv;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    public static EntropyResult Analyze(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return new EntropyResult();
        }

        var overall = Shannon(data);

        // 滑动窗口用 4 KB 步长 2 KB 做粗粒度采样，既能定位加密段，又不至于吃掉 CPU
        const int window = 4096;
        const int step = 2048;
        var windows = 0;
        var high = 0;
        double maxWindow = overall;

        if (data.Length >= window)
        {
            Span<long> counts = stackalloc long[256];
            // 简化：每个窗口独立统计（窗口很小，直接算）
            for (var offset = 0; offset + window <= data.Length; offset += step)
            {
                counts.Clear();
                for (var i = 0; i < window; i++)
                {
                    counts[data[offset + i]]++;
                }

                var e = Finish(counts, window);
                windows++;
                if (e > maxWindow)
                {
                    maxWindow = e;
                }

                if (e >= 7.5)
                {
                    high++;
                }

                // 超大数据只采样前面 2 MB 的窗口分布，避免成百上千次循环
                if (offset >= 2 * 1024 * 1024 && data.Length > 4 * 1024 * 1024)
                {
                    break;
                }
            }
        }

        return new EntropyResult
        {
            Overall = overall,
            MaxWindow = maxWindow,
            HighWindows = high,
            Windows = windows
        };
    }

    /// <summary>对文件按需读取头部做熵值采样（最多 2 MB）。</summary>
    public static EntropyResult AnalyzeFile(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, FileOptions.SequentialScan);
            var len = (int)Math.Min(fs.Length, 2 * 1024 * 1024);
            var buf = new byte[len];
            var read = 0;
            while (read < len)
            {
                var n = fs.Read(buf, read, len - read);
                if (n <= 0)
                {
                    break;
                }

                read += n;
            }

            return Analyze(buf.AsSpan(0, read));
        }
        catch
        {
            return new EntropyResult();
        }
    }

    /// <summary>该扩展名本身是压缩/编码格式时，高熵是正常的，不应直接当作可疑信号。</summary>
    public static bool IsCompressedContainer(string ext) => ext.ToLowerInvariant() switch
    {
        ".zip" or ".rar" or ".7z" or ".gz" or ".tgz" or ".bz2" or ".xz" or ".cab" or ".iso" or ".jar" or ".apk" or ".docx" or ".xlsx" or ".pptx" or ".docm" or ".xlsm" or ".pptm" or ".png" or ".jpg" or ".jpeg" or ".gif" or ".webp" or ".mp3" or ".mp4" or ".mkv" or ".avi" or ".wmv" or ".flv" or ".pdf" => true,
        _ => false
    };

    public static string ReadAscii(ReadOnlySpan<byte> data, int offset, int count)
    {
        if (offset < 0 || offset + count > data.Length)
        {
            return string.Empty;
        }

        return System.Text.Encoding.ASCII.GetString(data.Slice(offset, count));
    }

    public static ushort ReadU16(ReadOnlySpan<byte> data, int offset) =>
        offset >= 0 && offset + 2 <= data.Length ? BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2)) : (ushort)0;

    public static uint ReadU32(ReadOnlySpan<byte> data, int offset) =>
        offset >= 0 && offset + 4 <= data.Length ? BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4)) : 0;
}