using System.Text;
using WindGird.UI.Models;

namespace WindGird.UI.Services.Pe;

/// <summary>
/// training/features.py 的逐行移植。偏移量、缩放系数、裁剪顺序全部照搬，
/// 改动任何一处都会让线上分数整体偏移，所以这里不写"优化"版本的实现。
/// </summary>
public static class FeatureVectorizer
{
    public const int FeatureDim = 1537;

    public const int OffHist = 0;
    public const int OffByteEnt = 256;
    public const int OffGeneral = 512;
    public const int OffStrings = 519;
    public const int OffKeywords = 619;
    public const int OffHeader = 667;
    public const int OffSections = 758;
    public const int OffDataDirs = 930;
    public const int OffRich = 949;
    public const int OffAuth = 982;
    public const int OffImpExp = 990;

    private const int SectionsDim = 172;
    private const int ImportDim = 547;

    public static float[] Featurize(PeRecord rec)
    {
        var v = new float[FeatureDim];

        // ---------- 字节直方图 / 字节熵：按总和归一 ----------
        NormalizeIntoClipped(v, OffHist, rec.Histogram, 256);
        NormalizeIntoClipped(v, OffByteEnt, rec.ByteEntropy, 256);

        // ---------- general ----------
        var g = rec.General;
        var o = OffGeneral;
        v[o + 0] = Log(g.Size, 30.0);
        v[o + 1] = Clamp(g.Entropy / 8.0);
        v[o + 2] = g.IsPe > 0 ? 1f : 0f;
        for (var i = 0; i < 4; i++)
        {
            var b = i < g.StartBytes.Length ? g.StartBytes[i] : 0;
            v[o + 3 + i] = Clamp(b / 255.0);
        }

        // ---------- strings ----------
        var s = rec.Strings;
        o = OffStrings;
        v[o + 0] = Log(s.NumStrings, 14.0);
        v[o + 1] = Log(s.AvLength, 6.0);

        // printabledist 按最大值归一（不是按总和），和 features.py 一致
        var maxPd = 0;
        for (var i = 0; i < s.PrintableDist.Length && i < 96; i++)
        {
            maxPd = Math.Max(maxPd, s.PrintableDist[i]);
        }

        if (maxPd > 0)
        {
            var take = Math.Min(96, s.PrintableDist.Length);
            for (var i = 0; i < take; i++)
            {
                v[o + 2 + i] = Clamp((double)s.PrintableDist[i] / maxPd);
            }
        }

        v[o + 98] = Log(s.Printables, 20.0);
        v[o + 99] = Clamp(s.Entropy / 8.0);

        // ---------- keywords ----------
        HashCounts(v, OffKeywords, s.StringCounts, 48, 3.0);

        // ---------- header / coff ----------
        var hdr = rec.Header;
        var coff = hdr.Coff;
        o = OffHeader;

        v[o + 0] = Log(coff.Timestamp, 40.0);

        var machine = coff.Machine ?? string.Empty;
        string[] machineKeys = ["AMD64", "I386", "ARM64"];
        for (var i = 0; i < machineKeys.Length; i++)
        {
            if (machine.Contains(machineKeys[i], StringComparison.Ordinal))
            {
                v[o + 1 + i] = 1f;
            }
        }

        if (v[o + 1] + v[o + 2] + v[o + 3] == 0)
        {
            v[o + 4] = 1f; // other
        }

        v[o + 5] = Clamp(coff.NumberOfSections / 16.0);
        v[o + 6] = Log(coff.NumberOfSymbols, 20.0);
        v[o + 7] = Clamp(coff.SizeOfOptionalHeader / 512.0);
        v[o + 8] = Log(coff.PointerToSymbolTable, 40.0);
        SetBits(v, o + 9, coff.Characteristics, 16);

        // ---------- header / optional ----------
        var opt = hdr.Optional;
        var o2 = o + 25;
        (double Value, double Scale)[] numFields =
        [
            // EMBER2024 官方记录的 optional.magic 是数值（0x10B=267 / 0x20B=523）。
            (MagicValue(opt.Magic), 1000.0),
            (opt.MajorImageVersion, 20.0), (opt.MinorImageVersion, 20.0),
            (opt.MajorLinkerVersion, 50.0), (opt.MinorLinkerVersion, 50.0),
            (opt.MajorOperatingSystemVersion, 20.0), (opt.MinorOperatingSystemVersion, 20.0),
            (opt.MajorSubsystemVersion, 20.0), (opt.MinorSubsystemVersion, 20.0),
            (opt.SizeOfCode, 25.0), (opt.SizeOfHeaders, 15.0), (opt.SizeOfImage, 30.0),
            (opt.SizeOfInitializedData, 30.0), (opt.SizeOfUninitializedData, 30.0),
            (opt.SizeOfStackReserve, 30.0), (opt.SizeOfStackCommit, 30.0),
            (opt.SizeOfHeapReserve, 30.0), (opt.SizeOfHeapCommit, 30.0),
            (opt.AddressOfEntryPoint, 25.0), (opt.BaseOfCode, 25.0), (opt.BaseOfData, 25.0),
            // ImageBase 在 PE32+ 里是完整 64 位无符号值（内核映像会是 0xFFFFF800… 这种），
// record 里按 long 存会变成负数、log 之后归零，所以这里先转回 ulong 再取对数。
            ((double)(ulong)opt.ImageBase, 40.0), (opt.SectionAlignment, 20.0), (opt.Checksum, 25.0),
            (opt.NumberOfRvasAndSizes, 10.0)
        ];

        for (var i = 0; i < numFields.Length; i++)
        {
            v[o2 + i] = Log(numFields[i].Value, numFields[i].Scale);
        }

        var o3 = o2 + 25;
        var subsystem = opt.Subsystem ?? string.Empty;
        var subIndex = 0;
        string[] subsystemKeys = ["GUI", "CUI", "NATIVE", "EFI", "DRIVER", "RUNTIME", "POSIX"];
        for (var i = 0; i < subsystemKeys.Length; i++)
        {
            if (subsystem.Contains(subsystemKeys[i], StringComparison.Ordinal))
            {
                subIndex = i + 1;
                break;
            }
        }

        v[o3 + subIndex] = 1f;
        SetBits(v, o3 + 8, opt.DllCharacteristics, 16);

        // ---------- header / dos ----------
        var dos = hdr.Dos;
        var o4 = o3 + 24;
        long[] dosFields =
        [
            dos.EMagic, dos.ECblp, dos.ECp, dos.ECrlc, dos.ECparhdr, dos.EMinalloc, dos.EMaxalloc,
            dos.ESs, dos.ESp, dos.ECsum, dos.EIp, dos.ECs, dos.ELfarlc, dos.EOvno, dos.EOemid,
            dos.EOeminfo, dos.ELfanew
        ];

        for (var i = 0; i < dosFields.Length; i++)
        {
            v[o4 + i] = Clamp(dosFields[i] / 65535.0);
        }

        // ---------- sections ----------
        var sec = rec.Section;
        var secs = sec.Sections ?? [];
        o = OffSections;

        for (var i = 0; i < 8; i++)
        {
            var baseIdx = o + i * 20;
            if (i >= secs.Count)
            {
                continue;
            }

            var it = secs[i];
            v[baseIdx + 0] = Clamp(it.SizeRatio);
            v[baseIdx + 1] = Clamp(it.VsizeRatio / 10.0);
            v[baseIdx + 2] = Clamp(it.Entropy / 8.0);
            SetBits(v, baseIdx + 3, it.Props, 8);
            v[baseIdx + 11 + Hash(it.Name, 8)] = 1f;
        }

        var o5 = o + 160;
        var overlay = sec.Overlay ?? new OverlayInfo();
        v[o5 + 0] = Clamp(secs.Count / 16.0);
        v[o5 + 1] = Log(overlay.Size, 30.0);
        v[o5 + 2] = Clamp(overlay.SizeRatio);
        v[o5 + 3] = Clamp(overlay.Entropy / 8.0);
        v[o5 + 4 + Hash(sec.Entry, 8)] = 1f;

        // ---------- data directories ----------
        o = OffDataDirs;
        for (var i = 0; i < rec.DataDirectories.Count && i < 17; i++)
        {
            var d = rec.DataDirectories[i];
            v[o + i] = Log(d.Size, 25.0);
            if (i == 0)
            {
                v[o + 17] = Clamp(d.HasRelocs);
                v[o + 18] = Clamp(d.HasDynamicRelocs);
            }
        }

        // ---------- rich header ----------
        var rich = rec.RichHeader ?? [];
        o = OffRich;
        v[o + 0] = Clamp(rich.Count / 172.0);
        for (var i = 0; i + 1 < rich.Count; i += 2)
        {
            v[o + 1 + Hash($"{rich[i]}:{rich[i + 1]}", 32)] = 1f;
        }

        // ---------- authenticode ----------
        // 训练侧 extract_ember 的 authenticode 是硬编码口径：只保留"安全目录 size>0"这一个信号，
        // num_certs 取 0/1、no_countersigner 跟它一致，链深/时间等一律 0。
        // record 里仍然保留真实解析结果给界面展示，但特征必须按训练口径写。
        o = OffAuth;
        // DataDirectories[0] 是 has_relocs 字典，第 5 个目录（下标 5）才是 SECURITY。
        var hasSignature = rec.DataDirectories.Count > 5 && rec.DataDirectories[5].Size > 0 ? 1.0 : 0.0;
        v[o + 0] = Clamp(hasSignature / 8.0);
        v[o + 1] = 0f;
        v[o + 2] = 0f;
        v[o + 3] = (float)hasSignature;
        v[o + 4] = 0f;
        v[o + 5] = 0f;
        v[o + 6] = 0f;
        v[o + 7] = 0f;

        // ---------- imports / exports ----------
        o = OffImpExp;
        var dllCount = 0;
        var funcCount = 0;

        if (rec.Imports is not null)
        {
            foreach (var (dll, funcs) in rec.Imports)
            {
                if (funcs is null)
                {
                    continue;
                }

                dllCount++;
                funcCount += funcs.Count;

                v[o + Hash(dll, 48)] = 1f;

                var take = Math.Min(funcs.Count, 400);
                for (var i = 0; i < take; i++)
                {
                    v[o + 48 + Hash($"{dll}!{funcs[i]}", 448)] += 1f;
                }
            }
        }

        // 计数桶先裁剪到 3 再除以 3
        for (var i = 0; i < 448; i++)
        {
            v[o + 48 + i] = Math.Min(v[o + 48 + i], 3f) / 3f;
        }

        v[o + 496] = Log(dllCount, 8.0);
        v[o + 497] = Log(funcCount, 12.0);

        var exports = rec.Exports ?? [];
        v[o + 498] = Log(exports.Count, 14.0);
        var expTake = Math.Min(exports.Count, 200);
        for (var i = 0; i < expTake; i++)
        {
            var name = exports[i];
            if (!string.IsNullOrEmpty(name))
            {
                v[o + 499 + Hash(name, 48)] = 1f;
            }
        }

        return v;
    }

    // ================= 基础运算（与 features.py 一一对应） =================

    private static void NormalizeIntoClipped(float[] v, int offset, int[] counts, int dim)
    {
        if (counts is null)
        {
            return;
        }

        var sum = 0.0;
        for (var i = 0; i < dim && i < counts.Length; i++)
        {
            sum += counts[i];
        }

        if (sum <= 0)
        {
            return;
        }

        for (var i = 0; i < dim && i < counts.Length; i++)
        {
            v[offset + i] = Clamp(counts[i] / sum);
        }
    }

    private static void SetBits(float[] v, int offset, List<string>? items, int buckets)
    {
        if (items is null)
        {
            return;
        }

        foreach (var item in items)
        {
            v[offset + Hash(item, buckets)] = 1f;
        }
    }

    private static void HashCounts(float[] v, int offset, Dictionary<string, int>? mapping, int buckets, double logScale)
    {
        if (mapping is null)
        {
            return;
        }

        foreach (var (key, count) in mapping)
        {
            v[offset + Hash(key, buckets)] += (float)Math.Min(Math.Log(1.0 + Math.Max(0.0, count)) / logScale, 1.0);
        }

        for (var i = 0; i < buckets; i++)
        {
            v[offset + i] = Math.Min(v[offset + i], 1f);
        }
    }

    private static double MagicValue(int magic) => magic switch
    {
        0x10b => 267,
        0x20b => 523,
        _ => 0
    };

    private static float Log(double value, double scale)
    {
        if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0)
        {
            return 0f;
        }

        return (float)Math.Min(Math.Log(1.0 + value) / scale, 1.0);
    }

    private static float Clamp(double value)
    {
        if (double.IsNaN(value) || double.IsInfinity(value))
        {
            return 0f;
        }

        return (float)Math.Min(Math.Max(value, 0.0), 1.0);
    }

    /// <summary>zlib crc32，与 Python zlib.crc32 同值（用于哈希分桶）。</summary>
    public static int Hash(string? name, int buckets)
    {
        if (string.IsNullOrEmpty(name) || buckets <= 0)
        {
            return 0;
        }

        var crc = Crc32.Compute(Encoding.UTF8.GetBytes(name));
        return (int)(crc % (uint)buckets);
    }

    private static class Crc32
    {
        private static readonly uint[] Table = BuildTable();

        private static uint[] BuildTable()
        {
            var table = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                var c = i;
                for (var k = 0; k < 8; k++)
                {
                    c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
                }

                table[i] = c;
            }

            return table;
        }

        public static uint Compute(byte[] data)
        {
            var crc = 0xFFFFFFFFu;
            foreach (var b in data)
            {
                crc = Table[(crc ^ b) & 0xFF] ^ (crc >> 8);
            }

            return crc ^ 0xFFFFFFFFu;
        }
    }
}
