using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using WindGird.UI.Models;

namespace WindGird.UI.Services.Pe;

/// <summary>
/// 把 PE 文件解析成训练侧使用的那套特征记录。
/// 语义对齐 EMBER / MOTIF 的 raw feature 定义；这里不依赖任何第三方 PE 库，
/// 全部按 PE/COFF 规范手工解析，避免引入 LIEF 之类的原生依赖。
/// </summary>
public static class PeExtractor
{
    private const int EntropyWindow = 2048;
    private const int EntropyStep = 1024;

    /// <summary>字符串关键词统计改由 StringFeatures 用训练侧同款 14 条正则完成。</summary>
    public static PeRecord Extract(byte[] data)
    {
        var rec = new PeRecord
        {
            Sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant(),
            Histogram = BuildByteHistogram(data),
            ByteEntropy = BuildByteEntropyHistogram(data)
        };

        rec.General = new GeneralInfo
        {
            Size = data.Length,
            Entropy = Entropy(data),
            IsPe = IsPe(data) ? 1 : 0,
            StartBytes = data.Length >= 4
                ? [data[0], data[1], data[2], data[3]]
                : [.. data, .. new byte[4 - data.Length]]
        };

        rec.Strings = StringFeatures.Extract(data);

        if (!IsPe(data))
        {
            // 非 PE：header/section/imports 全部留空，向量里对应维度为 0，
            // 和训练时 lief 解析失败（lief_binary is None）的分支一致
            rec.Section = new SectionRoot { Entry = string.Empty, Sections = [] };
            return rec;
        }

        try
        {
            ParsePe(data, rec);
        }
        catch
        {
            // 畸形 PE 允许部分失败：已填好的字段保留，其余为默认值
            rec.General.IsPe = 1;
        }

        return rec;
    }

    // ==================== 通用统计 ====================

    public static bool IsPe(byte[] data) =>
        data.Length >= 0x40 && data[0] == (byte)'M' && data[1] == (byte)'Z' &&
        PeOffset(data) is var off && off > 0 && off + 4 <= data.Length &&
        data[off] == (byte)'P' && data[off + 1] == (byte)'E' && data[off + 2] == 0 && data[off + 3] == 0;

    private static int PeOffset(byte[] data) => data.Length >= 0x40 ? BitConverter.ToInt32(data, 0x3C) : 0;

    public static int[] BuildByteHistogram(byte[] data)
    {
        var counts = new int[256];
        foreach (var b in data)
        {
            counts[b]++;
        }

        return counts;
    }

    /// <summary>EMBER 的 2D 字节/熵直方图：16 个熵桶 × 16 个高半字节桶。</summary>
    public static int[] BuildByteEntropyHistogram(byte[] data)
    {
        var output = new int[256];

        if (data.Length == 0)
        {
            return output;
        }

        if (data.Length < EntropyWindow)
        {
            var (bin, counts) = EntropyBin(data);
            for (var i = 0; i < 16; i++)
            {
                output[bin * 16 + i] += counts[i];
            }

            return output;
        }

        for (var start = 0; start + EntropyWindow <= data.Length; start += EntropyStep)
        {
            var (bin, counts) = EntropyBin(new ReadOnlySpan<byte>(data, start, EntropyWindow));
            for (var i = 0; i < 16; i++)
            {
                output[bin * 16 + i] += counts[i];
            }
        }

        return output;

        static (int Bin, int[] Counts) EntropyBin(ReadOnlySpan<byte> block)
        {
            var counts = new int[16];
            foreach (var b in block)
            {
                counts[b >> 4]++;
            }

            var p = new double[16];
            for (var i = 0; i < 16; i++)
            {
                p[i] = (double)counts[i] / EntropyWindow;
            }

            var h = 0.0;
            for (var i = 0; i < 16; i++)
            {
                if (counts[i] > 0)
                {
                    h -= p[i] * Math.Log2(p[i]);
                }
            }

            h *= 2; // 由 256 桶降为 16 桶，信息量减半
            var bin = (int)(h * 2);
            if (bin >= 16)
            {
                bin = 15;
            }

            return (bin, counts);
        }
    }

    public static double Entropy(byte[] data) => Entropy(new ReadOnlySpan<byte>(data));

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
        {
            return 0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (var b in data)
        {
            counts[b]++;
        }

        var h = 0.0;
        var n = (double)data.Length;
        for (var i = 0; i < 256; i++)
        {
            if (counts[i] == 0)
            {
                continue;
            }

            var p = counts[i] / n;
            h -= p * Math.Log2(p);
        }

        return h;
    }

    // ==================== PE 结构解析 ====================

    private static void ParsePe(byte[] data, PeRecord rec)
    {
        var pe = PeOffset(data);
        var coff = pe + 4;

        var machine = BitConverter.ToUInt16(data, coff);
        var numberOfSections = BitConverter.ToUInt16(data, coff + 2);
        var timestamp = BitConverter.ToUInt32(data, coff + 4);
        var ptrSymTab = BitConverter.ToUInt32(data, coff + 8);
        var numSymbols = BitConverter.ToUInt32(data, coff + 12);
        var sizeOptHeader = BitConverter.ToUInt16(data, coff + 16);
        var characteristics = BitConverter.ToUInt16(data, coff + 18);

        rec.Header.Coff = new CoffInfo
        {
            Timestamp = timestamp,
            Machine = MachineName(machine),
            NumberOfSections = numberOfSections,
            NumberOfSymbols = (int)numSymbols,
            SizeOfOptionalHeader = sizeOptHeader,
            PointerToSymbolTable = ptrSymTab,
            Characteristics = CoffCharacteristics(characteristics)
        };

        rec.Header.Dos = ParseDos(data);

        var opt = coff + 20;
        if (opt + 2 <= data.Length)
        {
            var magic = BitConverter.ToUInt16(data, opt);
            var is64 = magic == 0x20b;
            rec.Header.Optional = is64 ? ParseOptional64(data, opt) : ParseOptional32(data, opt);
        }

        // ---- 节表 ----
        var secTable = opt + sizeOptHeader;
        var sections = new List<SectionItem>();
        var maxRawEnd = 0;

        for (var i = 0; i < numberOfSections; i++)
        {
            var s = secTable + i * 40;
            if (s + 40 > data.Length)
            {
                break;
            }

            var name = ReadName(data, s, 8).ToLowerInvariant();
            var vsize = BitConverter.ToUInt32(data, s + 8);
            var vaddr = BitConverter.ToUInt32(data, s + 12);
            var rawSize = BitConverter.ToUInt32(data, s + 16);
            var rawPtr = BitConverter.ToUInt32(data, s + 20);
            var secChars = BitConverter.ToUInt32(data, s + 36);

            var rawEnd = (int)Math.Min(data.Length, rawPtr + rawSize);
            maxRawEnd = Math.Max(maxRawEnd, rawEnd);

            var body = rawPtr < data.Length && rawSize > 0
                ? new ReadOnlySpan<byte>(data, (int)rawPtr, (int)Math.Min(rawSize, data.Length - rawPtr))
                : ReadOnlySpan<byte>.Empty;

            sections.Add(new SectionItem
            {
                Name = name,
                SizeRatio = data.Length > 0 ? Math.Min((double)rawSize / data.Length, 1.0) : 0,
                VsizeRatio = data.Length > 0 ? Math.Min((double)vsize / data.Length, 1.0) : 0,
                Entropy = Entropy(body),
                Props = SectionProps(secChars)
            });

            _ = vaddr;
        }

        rec.Section.Sections = sections;

        // ---- 入口所在节 ----
        rec.Section.Entry = EntrySection(rec.Header.Optional.AddressOfEntryPoint, data, secTable, numberOfSections);

        // ---- overlay ----
        var overlaySize = Math.Max(0, data.Length - maxRawEnd);
        rec.Section.Overlay = new OverlayInfo
        {
            Size = overlaySize,
            SizeRatio = data.Length > 0 ? (double)overlaySize / data.Length : 0,
            Entropy = overlaySize > 0 ? Entropy(new ReadOnlySpan<byte>(data, maxRawEnd, overlaySize)) : 0
        };

        // ---- 数据目录 ----
        var dirs = ParseDataDirectories(data, opt, rec.Header.Optional.Magic);
        rec.DataDirectories = dirs;

        // ---- 导入 / 导出 ----
        var is64Bit = rec.Header.Optional.Magic == 0x20b;
        var secSpans = Sections(data, secTable, numberOfSections);
        rec.Imports = ParseImports(data, secSpans, is64Bit);
        rec.Exports = ParseExports(data, secSpans);

        // ---- Rich header ----
        // 训练侧是 pefile.PE(data, fast_load=True)，pefile 在 fast_load 下不解析 rich header，
        // 所以整段 rich 特征在训练集里恒为 0。这里跟着留空，别自己解析出一个"更完整"的值。
        rec.RichHeader = [];

        // ---- 数字签名 ----
        rec.Authenticode = ParseAuthenticode(data, dirs);
    }

    private sealed record SectionSpan(string Name, uint VAddr, uint VSize, uint RawPtr, uint RawSize);

    private static List<SectionSpan> Sections(byte[] data, int secTable, int count)
    {
        var list = new List<SectionSpan>();
        for (var i = 0; i < count; i++)
        {
            var s = secTable + i * 40;
            if (s + 40 > data.Length)
            {
                break;
            }

            list.Add(new SectionSpan(
                ReadName(data, s, 8),
                BitConverter.ToUInt32(data, s + 12),
                BitConverter.ToUInt32(data, s + 8),
                BitConverter.ToUInt32(data, s + 20),
                BitConverter.ToUInt32(data, s + 16)));
        }

        return list;
    }

    private static long RvaToOffset(uint rva, List<SectionSpan> sections)
    {
        foreach (var s in sections)
        {
            var size = Math.Max(s.VSize, s.RawSize);
            if (rva >= s.VAddr && rva < s.VAddr + size)
            {
                return s.RawPtr + (rva - s.VAddr);
            }
        }

        return rva; // 落在头部时直接当偏移用
    }

    private static DosInfo ParseDos(byte[] d)
    {
        int U16(int off) => off + 2 <= d.Length ? BitConverter.ToUInt16(d, off) : 0;

        return new DosInfo
        {
            EMagic = U16(0),
            ECblp = U16(2),
            ECp = U16(4),
            ECrlc = U16(6),
            ECparhdr = U16(8),
            EMinalloc = U16(10),
            EMaxalloc = U16(12),
            ESs = U16(14),
            ESp = U16(16),
            ECsum = U16(18),
            EIp = U16(20),
            ECs = U16(22),
            ELfarlc = U16(24),
            EOvno = U16(26),
            EOemid = U16(36),
            EOeminfo = U16(38),
            ELfanew = d.Length >= 0x40 ? BitConverter.ToInt32(d, 0x3C) : 0
        };
    }

    private static OptionalInfo ParseOptional32(byte[] d, int o)
    {
        uint U32(int off) => off + 4 <= d.Length ? BitConverter.ToUInt32(d, off) : 0;
        ushort U16(int off) => off + 2 <= d.Length ? BitConverter.ToUInt16(d, off) : (ushort)0;

        return new OptionalInfo
        {
            Magic = 0x10b,
            MajorLinkerVersion = o + 2 < d.Length ? d[o + 2] : 0,
            MinorLinkerVersion = o + 3 < d.Length ? d[o + 3] : 0,
            SizeOfCode = U32(o + 4),
            SizeOfInitializedData = U32(o + 8),
            SizeOfUninitializedData = U32(o + 12),
            AddressOfEntryPoint = U32(o + 16),
            BaseOfCode = U32(o + 20),
            BaseOfData = U32(o + 24),
            ImageBase = U32(o + 28),
            SectionAlignment = U32(o + 32),
            MajorOperatingSystemVersion = U16(o + 40),
            MinorOperatingSystemVersion = U16(o + 42),
            MajorImageVersion = U16(o + 44),
            MinorImageVersion = U16(o + 46),
            MajorSubsystemVersion = U16(o + 48),
            MinorSubsystemVersion = U16(o + 50),
            SizeOfImage = U32(o + 56),
            SizeOfHeaders = U32(o + 60),
            Checksum = U32(o + 64),
            Subsystem = SubsystemName(U16(o + 68)),
            DllCharacteristics = DllCharacteristics(U16(o + 70)),
            SizeOfStackReserve = U32(o + 72),
            SizeOfStackCommit = U32(o + 76),
            SizeOfHeapReserve = U32(o + 80),
            SizeOfHeapCommit = U32(o + 84),
            NumberOfRvasAndSizes = (int)U32(o + 92)
        };
    }

    private static OptionalInfo ParseOptional64(byte[] d, int o)
    {
        uint U32(int off) => off + 4 <= d.Length ? BitConverter.ToUInt32(d, off) : 0;
        ulong U64(int off) => off + 8 <= d.Length ? BitConverter.ToUInt64(d, off) : 0;
        ushort U16(int off) => off + 2 <= d.Length ? BitConverter.ToUInt16(d, off) : (ushort)0;

        return new OptionalInfo
        {
            Magic = 0x20b,
            MajorLinkerVersion = o + 2 < d.Length ? d[o + 2] : 0,
            MinorLinkerVersion = o + 3 < d.Length ? d[o + 3] : 0,
            SizeOfCode = U32(o + 4),
            SizeOfInitializedData = U32(o + 8),
            SizeOfUninitializedData = U32(o + 12),
            AddressOfEntryPoint = U32(o + 16),
            BaseOfCode = U32(o + 20),
            ImageBase = (long)U64(o + 24),
            SectionAlignment = U32(o + 32),
            MajorOperatingSystemVersion = U16(o + 40),
            MinorOperatingSystemVersion = U16(o + 42),
            MajorImageVersion = U16(o + 44),
            MinorImageVersion = U16(o + 46),
            MajorSubsystemVersion = U16(o + 48),
            MinorSubsystemVersion = U16(o + 50),
            SizeOfImage = U32(o + 56),
            SizeOfHeaders = U32(o + 60),
            Checksum = U32(o + 64),
            Subsystem = SubsystemName(U16(o + 68)),
            DllCharacteristics = DllCharacteristics(U16(o + 70)),
            SizeOfStackReserve = (long)U64(o + 72),
            SizeOfStackCommit = (long)U64(o + 80),
            SizeOfHeapReserve = (long)U64(o + 88),
            SizeOfHeapCommit = (long)U64(o + 96),
            NumberOfRvasAndSizes = (int)U32(o + 108)
        };
    }

    private static List<DataDirInfo> ParseDataDirectories(byte[] d, int opt, int magic)
    {
        var baseOff = magic == 0x20b ? opt + 112 : opt + 96;
        var dllChars = opt + 72 <= d.Length ? BitConverter.ToUInt16(d, opt + 70) : (ushort)0;

        // 与 EMBER2024 官方记录布局一致：第 0 项是 {has_relocs, has_dynamic_relocs} 字典，
        // 其后 16 项才是 16 个数据目录（features.py 只读 size，对齐偏移不能错位）。
        var relocSize = baseOff + 5 * 8 + 8 <= d.Length ? BitConverter.ToUInt32(d, baseOff + 5 * 8 + 4) : 0u;
        var hasRelocs = relocSize > 0 ? 1 : 0;
        var hasDynamic = hasRelocs != 0 && (dllChars & 0x0040) != 0 ? 1 : 0;

        var list = new List<DataDirInfo>
        {
            new() { HasRelocs = hasRelocs, HasDynamicRelocs = hasDynamic }
        };

        for (var i = 0; i < 16; i++)
        {
            var p = baseOff + i * 8;
            var size = p + 8 <= d.Length ? BitConverter.ToUInt32(d, p + 4) : 0u;
            var rva = p + 8 <= d.Length ? BitConverter.ToUInt32(d, p) : 0u;

            _ = rva;
            list.Add(new DataDirInfo { Size = size });
        }

        return list;
    }

    private static Dictionary<string, List<string>> ParseImports(byte[] data, List<SectionSpan> sections, bool is64)
    {
        var result = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        var importOff = FindDirOffset(data, sections, 1);
        if (importOff < 0 || importOff + 20 > data.Length)
        {
            return result;
        }

        for (var i = 0; i < 512; i++)
        {
            var p = importOff + i * 20;
            if (p + 20 > data.Length)
            {
                break;
            }

            var originalThunk = BitConverter.ToUInt32(data, p);
            var nameRva = BitConverter.ToUInt32(data, p + 12);
            var firstThunk = BitConverter.ToUInt32(data, p + 16);

            if (originalThunk == 0 && nameRva == 0 && firstThunk == 0)
            {
                break;
            }

            var dllName = ReadAsciiAt(data, (int)RvaToOffset(nameRva, sections));
            if (string.IsNullOrEmpty(dllName))
            {
                continue;
            }

            var funcs = new List<string>();
            var thunkRva = originalThunk != 0 ? originalThunk : firstThunk;
            var thunkOff = (int)RvaToOffset(thunkRva, sections);

            for (var t = 0; t < 5000; t++)
            {
                if (thunkOff + (is64 ? 8 : 4) > data.Length)
                {
                    break;
                }

                ulong value = is64 ? BitConverter.ToUInt64(data, thunkOff) : BitConverter.ToUInt32(data, thunkOff);
                if (value == 0)
                {
                    break;
                }

                var ordinalFlag = is64 ? 0x8000000000000000UL : 0x80000000UL;
                if ((value & ordinalFlag) != 0)
                {
                    funcs.Add("ordinal" + (value & 0xFFFF).ToString());
                }
                else
                {
                    var nameRvaOfFunc = (uint)(value & 0x7FFFFFFF);
                    var fn = ReadAsciiAt(data, (int)RvaToOffset(nameRvaOfFunc, sections) + 2);
                    if (string.IsNullOrEmpty(fn))
                    {
                        break;
                    }

                    funcs.Add(fn);
                }

                thunkOff += is64 ? 8 : 4;
            }
            if (result.TryGetValue(dllName, out var existing))
            {
                existing.AddRange(funcs);
            }
            else
            {
                result[dllName] = funcs;
            }
        }

        return result;
    }

    private static List<string> ParseExports(byte[] data, List<SectionSpan> sections)
    {
        var exports = new List<string>();
        var off = FindDirOffset(data, sections, 0);
        if (off < 0 || off + 40 > data.Length)
        {
            return exports;
        }

        var numberOfNames = BitConverter.ToUInt32(data, off + 24);
        var addressOfNames = BitConverter.ToUInt32(data, off + 32);

        if (numberOfNames == 0 || addressOfNames == 0)
        {
            return exports;
        }

        var namesOff = (int)RvaToOffset(addressOfNames, sections);
        for (var i = 0; i < numberOfNames && i < 2000; i++)
        {
            var p = namesOff + i * 4;
            if (p + 4 > data.Length)
            {
                break;
            }

            var nameRva = BitConverter.ToUInt32(data, p);
            var name = ReadAsciiAt(data, (int)RvaToOffset(nameRva, sections));
            if (!string.IsNullOrEmpty(name))
            {
                exports.Add(name);
            }
        }

        return exports;
    }

    private static int FindDirOffset(byte[] data, List<SectionSpan> sections, int index)
    {
        var pe = PeOffset(data);
        var coff = pe + 4;
        var sizeOpt = BitConverter.ToUInt16(data, coff + 16);
        var opt = coff + 20;
        var magic = opt + 2 <= data.Length ? BitConverter.ToUInt16(data, opt) : (ushort)0;
        var baseOff = magic == 0x20b ? opt + 112 : opt + 96;
        var p = baseOff + index * 8;

        if (p + 8 > data.Length)
        {
            return -1;
        }

        var rva = BitConverter.ToUInt32(data, p);
        if (rva == 0)
        {
            return -1;
        }

        _ = sizeOpt;
        return (int)RvaToOffset(rva, sections);
    }

    private static List<int> ParseRichHeader(byte[] data, int pe)
    {
        var result = new List<int>();

        // pefile 用的是 find，即第一处 "Rich"，而且只看 e_lfanew 之前。
        // 这里必须跟着取第一个：文件里靠前的位置如果有一处偶然的 "Rich" 字样，
        // pefile 会从那儿开始解析并失败（结果为空），取最后一个反而能"解析成功"。
        var richPos = -1;
        for (var i = 0x80; i + 4 < pe && i + 4 < data.Length; i++)
        {
            if (data[i] == (byte)'R' && data[i + 1] == (byte)'i' && data[i + 2] == (byte)'c' && data[i + 3] == (byte)'h')
            {
                richPos = i;
                break;
            }
        }

        if (richPos < 0 || richPos + 8 > data.Length)
        {
            return result;
        }

        var key = BitConverter.ToUInt32(data, richPos + 4);

        var dansPos = -1;
        for (var i = 0x80; i + 4 <= richPos; i += 4)
        {
            var v = BitConverter.ToUInt32(data, i) ^ key;
            if (v == 0x536E6144) // "DanS"
            {
                dansPos = i;
                break;
            }
        }

        if (dansPos < 0)
        {
            return result;
        }

        // pefile 的硬性校验：DanS 之后是 3 个必须为 0 的填充 DWORD。
        // 少了这道校验，文件里偶然出现的 "Rich" 字样会被当成 rich header，
        // 特征就和训练侧（pefile 解析、多数系统 DLL 为空）对不上了。
        for (var p = dansPos + 4; p < dansPos + 16; p += 4)
        {
            if ((BitConverter.ToUInt32(data, p) ^ key) != 0)
            {
                return result;
            }
        }

        // DanS 之后还有 3 个 DWORD 的填充，然后才是 (compid, count) 对
        for (var p = dansPos + 16; p + 4 <= richPos; p += 4)
        {
            result.Add((int)(BitConverter.ToUInt32(data, p) ^ key));
        }

        return result;
    }

    private static AuthenticodeInfo ParseAuthenticode(byte[] data, List<DataDirInfo> dirs)
    {
        var info = new AuthenticodeInfo();

        try
        {
            var pe = PeOffset(data);
            var coff = pe + 4;
            var opt = coff + 20;
            var magic = opt + 2 <= data.Length ? BitConverter.ToUInt16(data, opt) : (ushort)0;
            var baseOff = magic == 0x20b ? opt + 112 : opt + 96;
            var p = baseOff + 4 * 8;

            if (p + 8 > data.Length)
            {
                return info;
            }

            var rva = BitConverter.ToUInt32(data, p);
            var size = BitConverter.ToUInt32(data, p + 4);

            if (rva == 0 || size <= 8 || rva + size > data.Length)
            {
                return info;
            }

            // WIN_CERTIFICATE：dwLength(4) wRevision(2) wCertificateType(2) bCertificate
            var blob = new byte[size - 8];
            Array.Copy(data, rva + 8, blob, 0, blob.Length);

            var cms = new SignedCms();
            cms.Decode(blob);

            info.NumCerts = cms.Certificates.Count;

            var selfSigned = false;
            var noCounter = 0;
            var latest = 0.0;

            foreach (var signer in cms.SignerInfos)
            {
                var cert = signer.Certificate;
                if (cert is not null &&
                    string.Equals(cert.Subject, cert.Issuer, StringComparison.OrdinalIgnoreCase))
                {
                    selfSigned = true;
                }

                if (signer.CounterSignerInfos.Count == 0)
                {
                    noCounter = 1;
                }

                foreach (var attr in signer.SignedAttributes)
                {
                    if (attr.Oid?.Value == "1.2.840.113549.1.9.5" && attr.Values.Count > 0)
                    {
                        var raw = attr.Values[0].RawData;
                        if (raw.Length >= 2)
                        {
                            var unix = DecodeAsn1Time(raw);
                            latest = Math.Max(latest, unix);
                        }
                    }
                }
            }

            info.SelfSigned = selfSigned ? 1 : 0;
            info.NoCounterSigner = noCounter;
            info.LatestSigningTime = latest;
            info.ChainMaxDepth = Math.Min(3, info.NumCerts);

            try
            {
                info.EmptyProgramName = 0;
                var chain = new X509Chain();
                _ = chain;
            }
            catch
            {
                // 证书链构建失败不影响其余字段
            }
        }
        catch
        {
            info.ParseError = 1;
        }

        return info;
    }

    /// <summary>解析 ASN.1 UTCTime / GeneralizedTime 为 Unix 秒。</summary>
    private static double DecodeAsn1Time(byte[] raw)
    {
        try
        {
            // 形如 0x18 len "20240101120000Z" 或 0x17 len "240101120000Z"
            var idx = 2;
            var text = Encoding.ASCII.GetString(raw, idx, Math.Min(raw.Length - idx, 20));
            text = text.TrimEnd('Z', '\0');

            if (DateTime.TryParseExact(text, ["yyyyMMddHHmmss", "yyMMddHHmmss"], null,
                    System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var dt))
            {
                return new DateTimeOffset(dt, TimeSpan.Zero).ToUnixTimeSeconds();
            }
        }
        catch
        {
            // 忽略
        }

        return 0;
    }

    // ==================== 名字映射 ====================

    private static string ReadName(byte[] d, int off, int len)
    {
        var end = off;
        while (end < off + len && end < d.Length && d[end] != 0)
        {
            end++;
        }

        return Encoding.ASCII.GetString(d, off, end - off);
    }

    private static string ReadAsciiAt(byte[] d, int off)
    {
        if (off < 0 || off >= d.Length)
        {
            return string.Empty;
        }

        var end = off;
        while (end < d.Length && end - off < 512 && d[end] != 0 && d[end] >= 0x20 && d[end] <= 0x7E)
        {
            end++;
        }

        return Encoding.ASCII.GetString(d, off, end - off);
    }

    private static string MachineName(ushort machine) => machine switch
    {
        0x8664 => "AMD64",
        0x014c => "I386",
        0xAA64 => "ARM64",
        0x01c0 or 0x01c2 or 0x01c4 => "ARM",
        0x0200 => "IA64",
        0 => "UNKNOWN",
        _ => "OTHER"
    };

    private static string SubsystemName(ushort subsystem) => subsystem switch
    {
        1 => "NATIVE",
        2 => "WINDOWS_GUI",
        3 => "WINDOWS_CUI",
        5 => "OS2_CUI",
        7 => "POSIX_CUI",
        9 => "WINDOWS_CE_GUI",
        10 => "EFI_APPLICATION",
        11 => "EFI_BOOT_SERVICE_DRIVER",
        12 => "EFI_RUNTIME_DRIVER",
        13 => "EFI_ROM",
        14 => "XBOX",
        16 => "WINDOWS_BOOT_APPLICATION",
        _ => "UNKNOWN"
    };

    /// <summary>
    /// COFF characteristics：按 PE/COFF 规范的真实位掩码映射（0x0040 为保留位，不映射）。
    /// 名称与 EMBER2024 官方记录 header.coff.characteristics 一致。
    /// </summary>
    private static readonly (ushort Bit, string Name)[] CoffChar =
    [
        (0x0001, "RELOCS_STRIPPED"), (0x0002, "EXECUTABLE_IMAGE"), (0x0004, "LINE_NUMS_STRIPPED"),
        (0x0008, "LOCAL_SYMS_STRIPPED"), (0x0010, "AGGRESSIVE_WS_TRIM"), (0x0020, "LARGE_ADDRESS_AWARE"),
        (0x0080, "BYTES_REVERSED_LO"), (0x0100, "32BIT_MACHINE"), (0x0200, "DEBUG_STRIPPED"),
        (0x0400, "REMOVABLE_RUN_FROM_SWAP"), (0x0800, "NET_RUN_FROM_SWAP"), (0x1000, "SYSTEM"),
        (0x2000, "DLL"), (0x4000, "UP_SYSTEM_ONLY"), (0x8000, "BYTES_REVERSED_HI")
    ];

    /// <summary>DllCharacteristics：真实位掩码（0x0020 起），与 EMBER2024 官方记录一致。</summary>
    private static readonly (ushort Bit, string Name)[] DllCharNames =
    [
        (0x0020, "HIGH_ENTROPY_VA"), (0x0040, "DYNAMIC_BASE"), (0x0080, "FORCE_INTEGRITY"),
        (0x0100, "NX_COMPAT"), (0x0200, "NO_ISOLATION"), (0x0400, "NO_SEH"), (0x0800, "NO_BIND"),
        (0x1000, "APPCONTAINER"), (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"), (0x8000, "TERMINAL_SERVER_AWARE")
    ];

    /// <summary>节区属性：EMBER2024 官方命名（CNT_CODE / MEM_EXECUTE ...）。</summary>
    private static readonly (uint Bit, string Name)[] SecChar =
    [
        (0x00000001, "TYPE_NOLOAD"), (0x00000020, "CNT_CODE"), (0x00000040, "CNT_INITIALIZED_DATA"),
        (0x00000080, "CNT_UNINITIALIZED_DATA"), (0x00000200, "LNK_INFO"), (0x00000800, "LNK_REMOVE"),
        (0x00001000, "LNK_COMDAT"), (0x00008000, "GPREL"), (0x00020000, "MEM_PURGEABLE"),
        (0x00040000, "MEM_LOCKED"), (0x00080000, "MEM_PRELOAD"), (0x01000000, "LNK_OVER"),
        (0x02000000, "MEM_DISCARDABLE"), (0x04000000, "MEM_NOT_CACHED"), (0x08000000, "MEM_NOT_PAGED"),
        (0x10000000, "MEM_SHARED"), (0x20000000, "MEM_EXECUTE"), (0x40000000, "MEM_READ"),
        (0x80000000, "MEM_WRITE")
    ];

    /// <summary>节区对齐位（Characteristics &amp; 0x00F00000）对应的官方名称。</summary>
    private static readonly string[] AlignNames =
    [
        "ALIGN_1BYTES", "ALIGN_2BYTES", "ALIGN_4BYTES", "ALIGN_8BYTES", "ALIGN_16BYTES", "ALIGN_32BYTES",
        "ALIGN_64BYTES", "ALIGN_128BYTES", "ALIGN_256BYTES", "ALIGN_512BYTES", "ALIGN_1024BYTES",
        "ALIGN_2048BYTES", "ALIGN_4096BYTES", "ALIGN_8192BYTES", "ALIGN_MASK"
    ];

    private static List<string> CoffCharacteristics(ushort c)
    {
        var list = new List<string>();
        foreach (var (bit, name) in CoffChar)
        {
            if ((c & bit) != 0)
            {
                list.Add(name);
            }
        }

        return list;
    }

    private static List<string> DllCharacteristics(ushort c)
    {
        var list = new List<string>();
        foreach (var (bit, name) in DllCharNames)
        {
            if ((c & bit) != 0)
            {
                list.Add(name);
            }
        }

        return list;
    }

    private static List<string> SectionProps(uint c)
    {
        var list = new List<string>();
        foreach (var (bit, name) in SecChar)
        {
            if ((c & bit) != 0)
            {
                list.Add(name);
            }
        }

        var al = c & 0x00F00000;
        if (al != 0)
        {
            var idx = (int)(al >> 20);
            if (idx >= 1 && idx <= 15)
            {
                list.Add(AlignNames[idx - 1]);
            }
        }

        return list;
    }

    private static string EntrySection(long entryPoint, byte[] data, int secTable, int count)
    {
        var entry = string.Empty;

        if (entryPoint > 0)
        {
            for (var i = 0; i < count; i++)
            {
                var s = secTable + i * 40;
                if (s + 40 > data.Length)
                {
                    break;
                }

                var vsize = BitConverter.ToUInt32(data, s + 8);
                var vaddr = BitConverter.ToUInt32(data, s + 12);

                // pefile 判定入口所在节时只用到 VirtualSize（不看 SizeOfRawData），
                // 而且它是"最后一个命中的节胜出"—— 不 break，重叠时后写的覆盖前面的。
                if (entryPoint >= vaddr && entryPoint < vaddr + Math.Max((long)vsize, 1))
                {
                    entry = ReadName(data, s, 8).ToLowerInvariant();
                }
            }
        }

        if (entry.Length == 0)
        {
            // 与 EMBER2024 官方 SectionInfo 一致：入口不在任何节内时回退到第一个可执行节。
            for (var i = 0; i < count; i++)
            {
                var s = secTable + i * 40;
                if (s + 40 > data.Length)
                {
                    break;
                }

                var chars = BitConverter.ToUInt32(data, s + 36);
                if ((chars & 0x20000000) != 0)
                {
                    entry = ReadName(data, s, 8).ToLowerInvariant();
                    break;
                }
            }
        }

        return entry;
    }
}
